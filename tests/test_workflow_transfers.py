import base64
import hashlib
import unittest
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

from telegram_assistant.backend import TelethonBackend
from telegram_assistant.security import Denied, Grant, Policy, RateGate
from telegram_assistant.service import SCOPES, Service
from telegram_assistant.transfers import (MAX_RANGE_BYTES, UPLOAD_PART_BYTES,
                                           MAX_DOCUMENT_UPLOAD_BYTES)


def b64(data):
    return base64.b64encode(data).decode('ascii')


class RangeTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.token = SCOPES.set(frozenset({'telegram:read'}))
        self.source_bytes = b'abc123' * 400000
        self.backend = TelethonBackend.__new__(TelethonBackend)
        self.backend.activate = AsyncMock()
        self.backend.resolve = AsyncMock(return_value=(42, 'user'))
        self.backend.peers = {42: object()}
        from telethon import types
        self.document = NS(id=123, size=len(self.source_bytes), mime_type='application/octet-stream',
                           attributes=[types.DocumentAttributeFilename('../source.zip')])
        self.message = NS(id=9, document=self.document, photo=None)
        self.ranges = []
        async def chunks(location, **kw):
            self.ranges.append(kw)
            offset = kw['offset']
            for i in range(kw['limit']):
                start = offset + i*kw['chunk_size']
                yield self.source_bytes[start:start+kw['chunk_size']]
        self.backend.client = NS(get_messages=AsyncMock(return_value=self.message), iter_download=chunks)
        self.service = Service(self.backend)

    async def asyncTearDown(self):
        SCOPES.reset(self.token)

    async def test_metadata_and_requested_range_only(self):
        info = await self.service.invoke('get_attachment_info', peer_id=42, message_id=9)
        self.assertEqual(info['filename'], 'source.zip')
        self.assertEqual(info['size_bytes'], len(self.source_bytes))
        self.assertEqual(self.ranges, [])
        result = bytearray(); offset=0
        while True:
            p = await self.service.invoke('read_attachment_range',peer_id=42,message_id=9,offset=offset,
                    length=MAX_RANGE_BYTES,expected_version=info['attachment_version'])
            a = base64.b64decode(p['data_base64'])
            self.assertEqual(hashlib.sha256(a).hexdigest(),p['chunk_sha256'])
            self.assertEqual(p['offset'],offset)
            result.extend(a)
            offset=p['next_offset']
            if offset is None: break
        self.assertEqual(bytes(result),self.source_bytes)
        self.assertEqual([r['offset'] for r in self.ranges],[0,MAX_RANGE_BYTES,2*MAX_RANGE_BYTES])
        self.assertEqual(sum(r['limit'] for r in self.ranges),5)

    async def test_larger_than_old_limit_only_small_range(self):
        self.document.size=100*1024**2
        info=await self.service.invoke('get_attachment_info',peer_id=42,message_id=9)
        r=await self.service.invoke('read_attachment_range',peer_id=42,message_id=9,offset=0,length=1000,
                                    expected_version=info['attachment_version'])
        self.assertEqual(len(base64.b64decode(r['data_base64'])),1000)
        self.assertEqual(self.ranges[0]['limit'],1)
        self.assertEqual(info['size_bytes'],100*1024**2)

    async def test_version_change_and_invalid_offset_fail_before_bytes(self):
        info=await self.service.invoke('get_attachment_info',peer_id=42,message_id=9)
        self.document.id=124
        a=await self.service.invoke('read_attachment_range',peer_id=42,message_id=9,offset=1,
                                    expected_version=info['attachment_version'])
        self.assertEqual(a,{'error':'attachment_changed'})
        self.assertEqual((await self.service.invoke('read_attachment_range',peer_id=42,message_id=9,offset=1))['error'],
                         'attachment_version_required')
        self.assertEqual(self.ranges,[])
        SCOPES.set(frozenset())
        self.assertEqual(await self.service.invoke('get_attachment_info',peer_id=42,message_id=9),{'error':'unauthorized'})


class UploadTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.token=SCOPES.set(frozenset({'telegram:read','telegram:send'}))
        self.now=1000
        self.backend=NS(resolve=AsyncMock(side_effect=lambda p:(p,'user')),is_human_user=AsyncMock(return_value=True),
            message=AsyncMock(return_value={'id':9,'text':'example'}),stage_document_part=AsyncMock(return_value=True),
            send_staged_document=AsyncMock(return_value=77),forward_one=AsyncMock(return_value=78))
        self.quotas=NS(reserve=lambda *a,**kw:self.reserved.append((a,kw)))
        self.reserved=[]
        self.policy=Policy([Grant(42,10000,1024,20,20)])
        self.service=Service(self.backend,self.policy,self.quotas,clock=lambda:self.now,gate=RateGate(limit=100))
        self.data=b'x'*UPLOAD_PART_BYTES+b'end'

    async def asyncTearDown(self):
        SCOPES.reset(self.token)

    async def begin(self, **kwargs):
        return await self.service.invoke('begin_document_upload',peer_id=42,filename='example.pdf',
                    size_bytes=len(self.data),expected_sha256=hashlib.sha256(self.data).hexdigest(),**kwargs)

    async def test_checksum_and_one_commit(self):
        a=await self.begin(caption='example'); self.assertIn('upload_id',a); uid=a['upload_id']
        self.assertEqual(self.backend.stage_document_part.await_count,0)
        self.assertEqual((await self.service.invoke('send_uploaded_document',peer_id=42,upload_id=uid))['error'],'upload_incomplete')
        x=await self.service.invoke('append_document_upload',peer_id=42,upload_id=uid,offset=0,data_base64=b64(self.data[:UPLOAD_PART_BYTES]))
        self.assertEqual(x['next_offset'],UPLOAD_PART_BYTES)
        self.assertEqual((await self.service.invoke('append_document_upload',peer_id=42,upload_id=uid,offset=0,data_base64=b64(self.data[:UPLOAD_PART_BYTES])))['acknowledged'],True)
        self.assertEqual(self.backend.stage_document_part.await_count,1)
        y=await self.service.invoke('append_document_upload',peer_id=42,upload_id=uid,offset=UPLOAD_PART_BYTES,data_base64=b64(b'end'))
        self.assertTrue(y['complete'])
        self.assertEqual(self.reserved,[])
        self.backend.send_staged_document.assert_not_awaited()
        r=await self.service.invoke('send_uploaded_document',peer_id=42,upload_id=uid)
        self.assertEqual(r['message_id'],77);self.assertTrue(r['sent'])
        self.assertEqual(len(self.reserved),1)
        self.assertEqual((await self.service.invoke('send_uploaded_document',peer_id=42,upload_id=uid))['error'],'upload_missing_or_expired')
        self.backend.send_staged_document.assert_awaited_once()

    async def test_scope_recipient_and_limits(self):
        SCOPES.set(frozenset({'telegram:read'}))
        self.assertEqual((await self.begin())['error'],'send_scope_required')
        self.backend.resolve.assert_not_awaited()
        SCOPES.set(frozenset({'telegram:read','telegram:send'}))
        a=await self.begin(); uid=a['upload_id']
        self.assertEqual((await self.service.invoke('append_document_upload',peer_id=43,upload_id=uid,offset=0,data_base64=b64(self.data[:UPLOAD_PART_BYTES])))['error'],'upload_missing_or_expired')
        self.assertEqual((await self.service.invoke('append_document_upload',peer_id=42,upload_id=uid,offset=1,data_base64='aA=='))['error'],'invalid_upload_offset')
        self.assertEqual((await self.service.invoke('append_document_upload',peer_id=42,upload_id=uid,offset=0,data_base64='aA=='))['error'],'invalid_upload_part_size')
        self.backend.stage_document_part.assert_not_awaited()
        self.now+=301
        self.assertEqual((await self.service.invoke('send_uploaded_document',peer_id=42,upload_id=uid))['error'],'upload_missing_or_expired')

    async def test_unknown_part_and_commit_do_not_repeat(self):
        a=await self.begin(); uid=a['upload_id']
        self.backend.stage_document_part.side_effect=RuntimeError('unknown result')
        r=await self.service.invoke('append_document_upload',peer_id=42,upload_id=uid,offset=0,data_base64=b64(self.data[:UPLOAD_PART_BYTES]))
        self.assertIn('error',r)
        self.assertEqual((await self.service.invoke('append_document_upload',peer_id=42,upload_id=uid,offset=0,data_base64=b64(self.data[:UPLOAD_PART_BYTES])))['error'],'upload_missing_or_expired')
        self.backend.stage_document_part.side_effect=None
        self.data=b'x'; a=await self.begin();uid=a['upload_id']
        await self.service.invoke('append_document_upload',peer_id=42,upload_id=uid,offset=0,data_base64=b64(self.data))
        self.backend.send_staged_document.side_effect=RuntimeError('unknown result')
        self.assertEqual((await self.service.invoke('send_uploaded_document',peer_id=42,upload_id=uid))['error'],'delivery_unknown')
        self.assertEqual((await self.service.invoke('send_uploaded_document',peer_id=42,upload_id=uid))['error'],'upload_missing_or_expired')
        self.backend.send_staged_document.assert_awaited_once()

    async def test_checksum_mismatch_and_cancel(self):
        self.data=b'x';a=await self.begin();uid=a['upload_id']
        r=await self.service.invoke('append_document_upload',peer_id=42,upload_id=uid,offset=0,data_base64=b64(b'z'))
        self.assertEqual(r['error'],'upload_sha256_mismatch')
        a=await self.begin();uid=a['upload_id']
        self.assertTrue((await self.service.invoke('cancel_document_upload',peer_id=42,upload_id=uid))['cancelled'])
        self.backend.send_staged_document.assert_not_awaited()

    async def test_forward_exact_message_existing_grant(self):
        r=await self.service.invoke('forward_message',source_peer_id=41,message_id=9,peer_id=42)
        self.assertEqual(r['message_id'],78)
        self.backend.forward_one.assert_awaited_once_with(41,9,42,None)
        self.assertEqual((await self.service.invoke('forward_message',source_peer_id=41,message_id=9,peer_id=43))['error'],'recipient_grant_required')
        self.assertEqual(self.backend.forward_one.await_count,1)

    async def test_telegram_upload_handle_uses_raw_parts_without_reupload(self):
        from telegram_assistant.transfers import DocumentUpload
        from telethon import types
        from telethon.tl.functions.upload import SaveBigFilePartRequest
        backend=TelethonBackend.__new__(TelethonBackend)
        backend.activate=AsyncMock(); backend.peers={42:object()}
        backend.client=AsyncMock(return_value=True)
        backend.client.send_file=AsyncMock(return_value=NS(id=91))
        upload=DocumentUpload.new(target=42,filename='large.bin',size=12*1024**2,
            expected_sha256='a'*64,caption='synthetic',reply_to=None,topic_id=None,now=1)
        part=b'x'*UPLOAD_PART_BYTES
        self.assertTrue(await backend.stage_document_part(upload,2,part))
        request=backend.client.await_args.args[0]
        self.assertIsInstance(request,SaveBigFilePartRequest)
        self.assertEqual(request.file_part,2)
        self.assertEqual(request.file_total_parts,upload.parts)
        self.assertEqual(request.bytes,part)
        self.assertEqual(await backend.send_staged_document(42,upload,None),91)
        arg=backend.client.send_file.await_args.args[1]
        self.assertIsInstance(arg,types.InputFileBig)
        self.assertEqual(arg.id,upload.telegram_file_id)
        self.assertTrue(backend.client.send_file.await_args.kwargs['force_document'])

    async def test_upload_capacity_and_maximum(self):
        self.data=b'x';self.assertIn('upload_id',await self.begin()); self.assertIn('upload_id',await self.begin())
        self.assertEqual((await self.begin())['error'],'upload_capacity_reached')
        r=await self.service.invoke('begin_document_upload',peer_id=42,filename='x.bin',size_bytes=MAX_DOCUMENT_UPLOAD_BYTES+1,expected_sha256='a'*64)
        self.assertIn('error',r)
