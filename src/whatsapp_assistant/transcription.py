"""Opt-in local audio transcription. No API keys or external requests."""
import asyncio
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import wave

from .security import Denied

MAX_AUDIO_BYTES = 5 * 1024 * 1024
MAX_AUDIO_SECONDS = 120
MAX_TRANSCRIPT_CHARS = 8000
PCM_BYTES_PER_SECOND = 16000 * 2
DEMUXERS = {
    "audio/ogg": "ogg", "audio/opus": "ogg",
    "audio/mpeg": "mp3", "audio/mp3": "mp3",
    "audio/wav": "wav", "audio/x-wav": "wav",
    "audio/mp4": "mov", "audio/m4a": "mov", "audio/x-m4a": "mov", "audio/aac": "aac",
    "audio/webm": "matroska",
}


class LocalTranscriber:
    def __init__(self, model, *, ffmpeg="ffmpeg", whisper="whisper-cli", threads=2):
        from shutil import which

        def executable(command):
            path = which(command)
            if path is None:
                raise Denied("transcription_runtime_missing")
            return str(Path(path).resolve())

        self.ffmpeg = executable(ffmpeg)
        self.whisper = executable(whisper)
        self.model = str(Path(model).resolve())
        if not Path(self.model).is_file():
            raise Denied("transcription_model_missing")
        if not 1 <= threads <= 8:
            raise Denied("invalid_transcription_threads")
        self.threads = threads

    @staticmethod
    async def _run(args, directory, timeout, error):
        proc = await asyncio.create_subprocess_exec(
            *args, cwd=directory, env={"PATH": os.defpath, "HOME": str(directory),
                                       "TMPDIR": str(directory), "LC_ALL": "C"},
            stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            if await asyncio.wait_for(proc.wait(), timeout) != 0:
                raise Denied(error)
        except TimeoutError:
            raise Denied("transcription_timeout") from None
        finally:
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await proc.wait()

    async def transcribe(self, raw, mime, language):
        demuxer = DEMUXERS.get(mime.split(";", 1)[0].strip().lower())
        if demuxer is None:
            raise Denied("unsupported_audio_format")
        if not 0 < len(raw) <= MAX_AUDIO_BYTES:
            raise Denied("invalid_media_response")

        with TemporaryDirectory(prefix="wa-transcribe-") as tmp:
            directory = Path(tmp)
            source, pcm, wav, output = (directory / name for name in (
                "input.audio", "decoded.pcm", "speech.wav", "transcript"))
            source.write_bytes(raw)
            # Force an audio demuxer rather than accepting manifests/playlists.
            # Decode one extra second to distinguish oversize from exact-limit input.
            await self._run([
                self.ffmpeg, "-nostdin", "-hide_banner", "-loglevel", "error", "-xerror",
                "-protocol_whitelist", "file", "-f", demuxer,
                *(["-enable_drefs", "0", "-use_absolute_path", "0"] if demuxer == "mov" else []),
                "-threads", "1", "-i", str(source),
                "-map", "0:a:0", "-t", str(MAX_AUDIO_SECONDS + 1), "-ac", "1", "-ar", "16000",
                "-c:a", "pcm_s16le", "-f", "s16le", str(pcm),
            ], directory, 12, "invalid_audio")
            size = pcm.stat().st_size
            if size > MAX_AUDIO_SECONDS * PCM_BYTES_PER_SECOND:
                raise Denied("audio_too_long")
            if size < PCM_BYTES_PER_SECOND // 5:
                raise Denied("audio_too_short")
            with wave.open(str(wav), "wb") as stream:
                stream.setparams((1, 2, 16000, 0, "NONE", "not compressed"))
                stream.writeframes(pcm.read_bytes())
            source.unlink()
            pcm.unlink()

            await self._run([
                self.whisper, "-ng", "-t", str(self.threads), "-m", self.model, "-l", language,
                "-nt", "-np", "-otxt", "-of", str(output), "-f", str(wav),
            ], directory, 65, "transcription_failed")
            with output.with_suffix(".txt").open(encoding="utf-8") as stream:
                transcript = stream.read(MAX_TRANSCRIPT_CHARS + 1).strip()
            if not transcript:
                raise Denied("speech_not_detected")
            return transcript[:MAX_TRANSCRIPT_CHARS], len(transcript) > MAX_TRANSCRIPT_CHARS
