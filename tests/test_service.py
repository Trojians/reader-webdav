import json
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.client import HTTPConnection
from pathlib import Path
from urllib import request, error

from src.service import (
    App, AppConfig, Importer, LOC_BOOK_FIELDS, LOC_BOOK_TOC_REGEX, ReaderLibrary,
    Store, WebDAV, _book_identity, _crypt, _decrypt, _inject_html, _safe_join,
    _validate_url, create_app, extract_archive, preprocess_txt, decode_text,
)

PAYLOAD = "\u7b2c1\u7ae0 \u6d4b\u8bd5\r\n\u6b63\u6587\r\n".encode("utf-8")

class DAVHandler(BaseHTTPRequestHandler):
    prefix = "/dav"
    paths = []
    moves = []
    mkcols = []
    files = {"/dav/sub/good.txt": PAYLOAD, "/dav/bad.rar": b"fake rar"}
    def do_PROPFIND(self):
        type(self).paths.append(self.path)
        entries = ([('/dav/sub/','sub',True),('/dav/bad.rar','bad.rar',False)] if self.path.rstrip('/')=='/dav' else [('/dav/sub/good.txt','good.txt',False)])
        body = ['<d:multistatus xmlns:d="DAV:">']
        for href, name, directory in entries:
            kind = '<d:collection/>' if directory else ''
            body.append(f'<d:response><d:href>{href}</d:href><d:propstat><d:prop><d:displayname>{name}</d:displayname><d:getcontentlength>{len(self.files.get(href,b""))}</d:getcontentlength><d:getlastmodified>Wed, 01 Jan 2025 00:00:00 GMT</d:getlastmodified><d:resourcetype>{kind}</d:resourcetype></d:prop></d:propstat></d:response>')
        body.append('</d:multistatus>'); data=''.join(body).encode()
        self.send_response(207); self.send_header('Content-Length',str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        type(self).paths.append(self.path); data=self.files.get(self.path,b'')
        self.send_response(200); self.send_header('Content-Length',str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_MKCOL(self): type(self).mkcols.append(self.path); self.send_response(201); self.end_headers()
    def do_MOVE(self): type(self).moves.append((self.path,self.headers.get('Destination'))); self.send_response(201); self.end_headers()
    def do_PUT(self): self.send_response(201); self.end_headers()
    def log_message(self,*args): pass

class BackendHandler(BaseHTTPRequestHandler):
    received=None
    def do_POST(self):
        type(self).received=(self.headers, self.rfile.read(int(self.headers.get('Content-Length','0'))))
        data=b'<html><body>ok</body></html>'; self.send_response(200); self.send_header('Content-Type','text/html; charset=utf-8'); self.send_header('Content-Length',str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        if self.path == '/br':
            data=b'compressed-by-backend'; self.send_response(200); self.send_header('Content-Type','text/html'); self.send_header('Content-Encoding','br'); self.send_header('Content-Length',str(len(data))); self.end_headers(); self.wfile.write(data); return
        data=b'{"ok":true}'; self.send_response(200); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(data))); self.end_headers(); self.wfile.write(data)
    def log_message(self,*args): pass

class ServiceTests(unittest.TestCase):
    def setUp(self): DAVHandler.paths=[]; DAVHandler.moves=[]; DAVHandler.mkcols=[]
    def test_reader_port_configuration_is_pinned_to_gateway_backend(self):
        root = Path(__file__).resolve().parents[1]
        entrypoint = (root / 'entrypoint.sh').read_text(encoding='utf-8')
        dockerfile = (root / 'Dockerfile').read_text(encoding='utf-8')
        self.assertIn('-Dreader.server.port=8081', entrypoint)
        self.assertIn('--reader.server.port=8081', entrypoint)
        self.assertIn('READER_SERVER_PORT=8081', dockerfile)

    def server(self, handler):
        server=ThreadingHTTPServer(('127.0.0.1',0),handler); threading.Thread(target=server.serve_forever,daemon=True).start(); self.addCleanup(server.server_close); self.addCleanup(server.shutdown); return server
    def config(self, storage, **kwargs): return AppConfig(storage=storage,db=storage/'db.sqlite',encryption_key='test-key',workers=1,auto_restart_reader=False,**kwargs)
    def wait_job(self, store, job):
        deadline=time.time()+8
        while time.time()<deadline:
            row=store.db.execute('SELECT status FROM jobs WHERE id=?',(job,)).fetchone()
            if row and row[0] in ('done','failed'): return store.db.execute('SELECT * FROM jobs WHERE id=?',(job,)).fetchone()
            time.sleep(.02)
        self.fail('import job timed out')
    def test_identity_formats(self):
        cases={
          '\u300a\u4e66\u540d\u300b\u4f5c\u8005\uff1a\u5f20\u4e09.txt':('\u4e66\u540d','\u5f20\u4e09'),
          '\u4e66\u540d\uff081-500\u7ae0\uff09.txt':('\u4e66\u540d','\u4f5a\u540d'),
          '\u4e66\u540d\uff08\u7cbe\u6821\u7248\u5168\u672c\u756a\u5916\uff09\u4f5c\u8005\uff1aX.txt':('\u4e66\u540d','X'),
          '\u4e66\u540d_\u5f20\u4e09.txt':('\u4e66\u540d','\u5f20\u4e09'),
          '\u4e66\u540d - \u5f20\u4e09.txt':('\u4e66\u540d','\u5f20\u4e09'),
          '\u4e66\u540d_\u4f5c\u8005.txt':('\u4e66\u540d','\u4f5a\u540d'),
          '\u6211\u7684\u4f5c\u8005\u751f\u6daf_\u5f20\u4e09.txt':('\u6211\u7684\u4f5c\u8005\u751f\u6daf','\u5f20\u4e09'),
          '\u53ea\u6709\u4e66\u540d.txt':('\u53ea\u6709\u4e66\u540d','\u4f5a\u540d')}
        cases['\u4e66\u540d\uff081-500\u7ae0\uff09.txt']=('\u4e66\u540d','\u4f5a\u540d')
        for filename, expected in cases.items(): self.assertEqual(_book_identity(filename),expected,filename)
    def test_bookshelf_schema_latest_title_and_replace_preservation(self):
        tmp_context=tempfile.TemporaryDirectory(); self.addCleanup(tmp_context.cleanup); tmp=tmp_context.name
        storage=Path(tmp); library=ReaderLibrary(storage); incoming=storage/'input.txt'; incoming.write_text('\u7b2c1\u7ae0 \u5f00\u7bc7\ntext\n\u7b2c2\u7ae0 \u7ec8\u7ae0\nmore',encoding='utf-8')
        result=library.import_file(incoming,'\u4e66\u540d_\u4f5c\u8005.txt'); entry=result['entry']
        self.assertEqual(set(entry),LOC_BOOK_FIELDS); self.assertEqual(entry['tocUrl'],LOC_BOOK_TOC_REGEX); self.assertEqual(entry['latestChapterTitle'],'\u7b2c2\u7ae0 \u7ec8\u7ae0')
        self.assertEqual(entry['author'],'\u4f5a\u540d'); self.assertTrue(isinstance(entry['durChapterTime'],int)); self.assertIsNone(entry['coverUrl'])
        entry.update(durChapterIndex=7,durChapterPos=88,customTag='mine',kind='custom'); library._write([entry])
        incoming.write_text('\u7b2c1\u7ae0 \u65b0\u7248',encoding='utf-8'); replaced=library.import_file(incoming,'\u4e66\u540d_\u4f5c\u8005.txt',replace=True)['entry']
        self.assertEqual((replaced['durChapterIndex'],replaced['durChapterPos'],replaced['customTag'],replaced['kind']),(7,88,'mine','custom'))
    def test_webdav_dav_prefix_browse_import_and_scan(self):
        server=self.server(DAVHandler)
        tmp_context=tempfile.TemporaryDirectory(); self.addCleanup(tmp_context.cleanup); tmp=tmp_context.name
        storage=Path(tmp); store=Store(self.config(storage)); self.addCleanup(store.db.close); store.execute('INSERT INTO sources(id,name,url,username,password,root,created_at) VALUES(?,?,?,?,?,?,?)',('s','mock',f'http://127.0.0.1:{server.server_port}/dav','',_crypt('', 'test-key'), '',time.time()))
        importer=Importer(store); self.addCleanup(importer.executor.shutdown,True)
        dav=WebDAV(f'http://127.0.0.1:{server.server_port}/dav','',''); entries=dav.browse('sub'); self.assertIn('good.txt',[x['name'] for x in entries])
        job=importer.start('s'); row=self.wait_job(store,job); self.assertEqual(row['status'],'done'); self.assertEqual(row['failed'],1)
        self.assertTrue(any(path=='/dav/sub/good.txt' for path in DAVHandler.paths)); self.assertFalse(any('/dav/dav' in path for path in DAVHandler.paths))
    def test_readonly_import_backup_refusal_and_move_log(self):
        server=self.server(DAVHandler)
        tmp_context=tempfile.TemporaryDirectory(); self.addCleanup(tmp_context.cleanup); tmp=tmp_context.name
        storage=Path(tmp); store=Store(self.config(storage)); self.addCleanup(store.db.close); store.execute('INSERT INTO sources(id,name,url,username,password,root,readonly,created_at,move_after_import) VALUES(?,?,?,?,?,?,?,?,?)',('s','mock',f'http://127.0.0.1:{server.server_port}/dav','',_crypt('', 'test-key'),'',1,time.time(),1))
        importer=Importer(store); self.addCleanup(importer.executor.shutdown,True); row=self.wait_job(store,importer.start('s'))
        self.assertEqual(row['status'],'done'); self.assertIn('\u53ea\u8bfb',row['log']); self.assertTrue((storage/'data/default/bookshelf.json').exists()); self.assertEqual(DAVHandler.moves,[])
        with self.assertRaisesRegex(ValueError,'\u53ea\u8bfb'): importer.backup('s')
    def test_move_only_successful_import_and_single_mkcol(self):
        server=self.server(DAVHandler)
        tmp_context=tempfile.TemporaryDirectory(); self.addCleanup(tmp_context.cleanup); tmp=tmp_context.name
        storage=Path(tmp); store=Store(self.config(storage)); self.addCleanup(store.db.close); store.execute('INSERT INTO sources(id,name,url,username,password,root,created_at,move_after_import) VALUES(?,?,?,?,?,?,?,?)',('s','mock',f'http://127.0.0.1:{server.server_port}/dav','',_crypt('', 'test-key'),'',time.time(),1))
        importer=Importer(store); self.addCleanup(importer.executor.shutdown,True); self.assertEqual(store.db.execute('SELECT move_after_import FROM sources').fetchone()[0],1); row=self.wait_job(store,importer.start('s'))
        self.assertEqual(row['failed'],1); self.assertEqual(len(DAVHandler.moves),1); self.assertEqual(DAVHandler.moves[0][0],'/dav/sub/good.txt'); self.assertEqual(len(DAVHandler.mkcols),1)
        self.assertIn('good.txt',DAVHandler.moves[0][1]); self.assertIn('bad.rar',row['log'])
    def test_api_empty_root_browse_sort_and_escape(self):
        server=self.server(DAVHandler)
        tmp_context=tempfile.TemporaryDirectory(); self.addCleanup(tmp_context.cleanup); tmp=tmp_context.name
        cfg=self.config(Path(tmp)); handler,store,importer=create_app(cfg); self.addCleanup(store.db.close); store.execute('INSERT INTO sources(id,name,url,username,password,root,created_at) VALUES(?,?,?,?,?,?,?)',('s','mock',f'http://127.0.0.1:{server.server_port}/dav','',_crypt('', 'test-key'),'sub',time.time()))
        app=App(('127.0.0.1',0),handler); threading.Thread(target=app.serve_forever,daemon=True).start(); self.addCleanup(app.server_close); self.addCleanup(app.shutdown); self.addCleanup(importer.executor.shutdown,True)
        def get(path):
            try:
                with request.urlopen(f'http://127.0.0.1:{app.server_port}{path}') as r:return r.status,json.loads(r.read())
            except error.HTTPError as e:return e.code,json.loads(e.read())
        status,result=get('/webdav-import/api/sources/s/browse?path='); self.assertEqual(status,200); self.assertEqual(result['path'],'sub')
        self.assertEqual(get('/webdav-import/api/sources/s/browse?path=../outside')[0],400)
    def test_scan_interval_empty_and_invalid_api(self):
        tmp_context=tempfile.TemporaryDirectory(); self.addCleanup(tmp_context.cleanup); tmp=tmp_context.name
        handler,store,importer=create_app(self.config(Path(tmp))); self.addCleanup(store.db.close); app=App(('127.0.0.1',0),handler); threading.Thread(target=app.serve_forever,daemon=True).start(); self.addCleanup(app.server_close); self.addCleanup(app.shutdown); self.addCleanup(importer.executor.shutdown,True)
        def post(payload):
            req=request.Request(f'http://127.0.0.1:{app.server_port}/webdav-import/api/sources',data=json.dumps(payload).encode(),headers={'Content-Type':'application/json'},method='POST')
            try:
                with request.urlopen(req) as r:return r.status,json.loads(r.read())
            except error.HTTPError as e:return e.code,json.loads(e.read())
        status,created=post({'name':'n','url':'http://127.0.0.1:1','scan_interval':''}); self.assertEqual(status,201)
        self.assertEqual(store.db.execute('SELECT scan_interval FROM sources WHERE id=?',(created['id'],)).fetchone()[0],0)
        status,body=post({'name':'bad','url':'http://127.0.0.1:1','scan_interval':'oops'}); self.assertEqual(status,400); self.assertIn('\u626b\u63cf',body['error'])
    def test_sorting_results_and_html_injection(self):
        tmp_context=tempfile.TemporaryDirectory(); self.addCleanup(tmp_context.cleanup); tmp=tmp_context.name
        from src.service import _sort_entries
        rows=[{'name':'b','size':1,'modified':'2025-01-01'},{'name':'a','size':3,'modified':'2024-01-01'}]
        for field in ('name','size','modified'):
            for direction in ('asc','desc'):
                got=_sort_entries(rows,field,direction); values=[x[field] for x in got]; self.assertEqual(values,sorted(values,reverse=direction=='desc'))
        self.assertIn('WebDAV \u5bfc\u5165'.encode(),_inject_html(b'<html><body>x</body></html>','text/html'))
        self.assertEqual(_inject_html(b'x','application/json'),b'x')
    def test_proxy_post_hop_headers_and_html_injection(self):
        backend=self.server(BackendHandler)
        tmp_context=tempfile.TemporaryDirectory(); self.addCleanup(tmp_context.cleanup); tmp=tmp_context.name
        cfg=self.config(Path(tmp),backend_url=f'http://127.0.0.1:{backend.server_port}');handler,store,importer=create_app(cfg); self.addCleanup(store.db.close); app=App(('127.0.0.1',0),handler); threading.Thread(target=app.serve_forever,daemon=True).start(); self.addCleanup(app.server_close); self.addCleanup(app.shutdown); self.addCleanup(importer.executor.shutdown,True)
        body=b'{"hello":"reader"}';req=request.Request(f'http://127.0.0.1:{app.server_port}/api-check',data=body,headers={'Content-Type':'application/json','Connection':'X-Remove','X-Remove':'bad'},method='POST')
        with request.urlopen(req) as response: result=response.read()
        self.assertEqual(BackendHandler.received[1],body);self.assertIn('WebDAV \u5bfc\u5165'.encode(),result)

    def test_root_api_sources_get_and_post_are_proxied_to_reader(self):
        class APIRouterBackend(BackendHandler):
            get_paths=[]
            def do_GET(self):
                type(self).get_paths.append(self.path)
                body=b'{"reader":"sources"}'
                self.send_response(200); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)
            def do_POST(self):
                type(self).received=(self.headers,self.rfile.read(int(self.headers.get('Content-Length','0'))))
                body=b'{"reader":"created"}'
                self.send_response(201); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)
        backend=self.server(APIRouterBackend); APIRouterBackend.get_paths=[]
        tmp_context=tempfile.TemporaryDirectory(); self.addCleanup(tmp_context.cleanup)
        handler,store,importer=create_app(self.config(Path(tmp_context.name),backend_url=f'http://127.0.0.1:{backend.server_port}')); self.addCleanup(store.db.close)
        app=App(('127.0.0.1',0),handler); threading.Thread(target=app.serve_forever,daemon=True).start(); self.addCleanup(app.server_close); self.addCleanup(app.shutdown); self.addCleanup(importer.executor.shutdown,True)
        with request.urlopen(f'http://127.0.0.1:{app.server_port}/api/sources') as response:
            self.assertEqual(response.read(),b'{"reader":"sources"}')
        body=b'{"source":"reader"}'; req=request.Request(f'http://127.0.0.1:{app.server_port}/api/sources',data=body,headers={'Content-Type':'application/json'},method='POST')
        with request.urlopen(req) as response:
            self.assertEqual(response.status,201); self.assertEqual(response.read(),b'{"reader":"created"}')
        self.assertEqual(APIRouterBackend.get_paths,['/api/sources'])
        self.assertEqual(APIRouterBackend.received[1],body)

    def test_proxy_preserves_unsupported_content_encoding(self):
        backend=self.server(BackendHandler); tmp_context=tempfile.TemporaryDirectory(); self.addCleanup(tmp_context.cleanup)
        handler,store,importer=create_app(self.config(Path(tmp_context.name),backend_url=f'http://127.0.0.1:{backend.server_port}')); self.addCleanup(store.db.close); app=App(('127.0.0.1',0),handler); threading.Thread(target=app.serve_forever,daemon=True).start(); self.addCleanup(app.server_close); self.addCleanup(app.shutdown); self.addCleanup(importer.executor.shutdown,True)
        with request.urlopen(f'http://127.0.0.1:{app.server_port}/br') as response:
            self.assertEqual(response.headers.get('Content-Encoding'),'br'); self.assertEqual(response.read(),b'compressed-by-backend')

    def test_proxy_decodes_chunked_request_and_filters_hop_headers(self):
        backend=self.server(BackendHandler)
        tmp_context=tempfile.TemporaryDirectory(); self.addCleanup(tmp_context.cleanup); tmp=tmp_context.name
        cfg=self.config(Path(tmp),backend_url=f'http://127.0.0.1:{backend.server_port}');handler,store,importer=create_app(cfg); self.addCleanup(store.db.close); app=App(('127.0.0.1',0),handler); threading.Thread(target=app.serve_forever,daemon=True).start(); self.addCleanup(app.server_close); self.addCleanup(app.shutdown); self.addCleanup(importer.executor.shutdown,True)
        conn=HTTPConnection('127.0.0.1',app.server_port); conn.putrequest('POST','/chunked'); conn.putheader('Transfer-Encoding','chunked'); conn.putheader('Connection','X-Remove'); conn.putheader('X-Remove','bad'); conn.putheader('Content-Type','application/json'); conn.endheaders(); conn.send(b'7\r\n{"x":1}\r\n0\r\n\r\n'); response=conn.getresponse(); response.read(); conn.close()
        self.assertEqual(BackendHandler.received[1],b'{"x":1}'); self.assertIsNone(BackendHandler.received[0].get('Transfer-Encoding')); self.assertIsNone(BackendHandler.received[0].get('X-Remove'))
    def test_download_limit_stops_and_removes_partial(self):
        class Response:
            status=200
            def __enter__(self): return self
            def __exit__(self,*args): pass
            def __init__(self):self.chunks=iter([b'1234',b'5678'])
            def read(self,n):return next(self.chunks,b'')
        tmp_context=tempfile.TemporaryDirectory(); self.addCleanup(tmp_context.cleanup); tmp=tmp_context.name
        dav=WebDAV('http://127.0.0.1:1','','');dav._request=lambda *a,**k:Response();dest=Path(tmp)/'partial'
        with self.assertRaises(ValueError):dav.download('x',dest,max_size=5)
        self.assertFalse(dest.exists())
    def test_zip_total_extraction_limit(self):
        import zipfile
        tmp_context=tempfile.TemporaryDirectory(); self.addCleanup(tmp_context.cleanup); tmp=tmp_context.name
        root=Path(tmp);archive=root/'a.zip'
        with zipfile.ZipFile(archive,'w') as z:z.writestr('a.txt',b'1234');z.writestr('b.txt',b'5678')
        with self.assertRaises(ValueError):extract_archive(archive,root/'out',6)
    def test_backup_path_rejects_parent(self):
        from src.service import _safe_remote_path
        with self.assertRaises(ValueError):_safe_remote_path('folder/../secret.json')
    def test_encryption_processing_and_safe_path(self):
        value=_crypt('secret','test-key');self.assertEqual(_decrypt(value,'test-key'),'secret');self.assertEqual(_decrypt(value.encode(),'test-key'),'secret');self.assertNotEqual(value,'secret')
        self.assertIn('\u7b2c1\u7ae0',preprocess_txt(PAYLOAD).decode())
        tmp_context=tempfile.TemporaryDirectory(); self.addCleanup(tmp_context.cleanup); tmp=tmp_context.name
        with self.assertRaises(ValueError):_safe_join(Path(tmp),'../escape')
        with self.assertRaises(ValueError):_validate_url('ftp://example.invalid')
    def test_html_non_html_behavior(self):
        self.assertEqual(_inject_html(b'plain','application/json'),b'plain')

    def test_upgrade_headers_are_preserved_only_for_websocket(self):
        from src.service import _forward_headers
        from email.message import Message
        headers=Message(); headers['Connection']='Upgrade'; headers['Upgrade']='websocket'; headers['Sec-WebSocket-Key']='abc'
        normal=_forward_headers(headers); upgrade=_forward_headers(headers,preserve_upgrade=True)
        self.assertNotIn('Connection',normal); self.assertNotIn('Upgrade',normal)
        self.assertEqual(upgrade['Connection'],'Upgrade'); self.assertEqual(upgrade['Upgrade'],'websocket'); self.assertEqual(upgrade['Sec-WebSocket-Key'],'abc')

    def test_decode_text_long_samples_for_supported_encodings(self):
        simplified="\u7b2c1\u7ae0 \u5f00\u59cb\uff0c\u8fd9\u662f\u4e00\u6bb5\u5b8c\u6574\u7684\u5c0f\u8bf4\u6b63\u6587\u3002\u4e3b\u4eba\u516c\u7f13\u6162\u8d70\u8fdb\u5c71\u6797\uff0c\u770b\u89c1\u8fdc\u65b9\u706f\u706b\u95ea\u70c1\u3002\n\u7b2c2\u7ae0 \u65c5\u7a0b\u7ee7\u7eed\uff0c\u591c\u98ce\u4ece\u7a97\u5916\u8f7b\u8f7b\u5439\u8fc7\u3002\u4ed6\u6536\u8d77\u4fe1\u4ef6\uff0c\u51b3\u5b9a\u660e\u65e9\u518d\u51fa\u53d1\u3002"
        traditional="\u7b2c1\u7ae0 \u958b\u59cb\uff0c\u9019\u662f\u4e00\u6bb5\u5b8c\u6574\u7684\u5c0f\u8aaa\u6b63\u6587\u3002\u4e3b\u4eba\u516c\u7de9\u6162\u8d70\u9032\u5c71\u6797\uff0c\u770b\u898b\u9060\u65b9\u71c8\u706b\u9583\u720d\u3002\n\u7b2c2\u7ae0 \u65c5\u9014\u7e7c\u7e8c\uff0c\u591c\u98a8\u5f9e\u7a97\u5916\u8f15\u8f15\u5439\u904e\u3002\u4ed6\u6536\u8d77\u4fe1\u4ef6\uff0c\u6c7a\u5b9a\u660e\u65e9\u518d\u51fa\u767c\u3002"
        samples=[
            (simplified.encode('gbk'),simplified),
            (traditional.encode('big5'),traditional),
            (simplified.encode('utf-8'),simplified),
            (b'\xff\xfe'+simplified.encode('utf-16-le'),simplified),
            (b'\xfe\xff'+simplified.encode('utf-16-be'),simplified),
            (simplified.encode('utf-16-le'),simplified),
        ]
        for raw,expected in samples:
            with self.subTest(prefix=raw[:4]): self.assertEqual(decode_text(raw),expected)
        self.assertNotIn('\ufeff',decode_text(b'\xff\xfe'+simplified.encode('utf-16-le')))
        self.assertNotIn('\ufeff',decode_text(b'\xfe\xff'+simplified.encode('utf-16-be')))

    def test_webdav_filters_self_entry_and_sorts_http_dates(self):
        class SelfDAV(DAVHandler):
            def do_PROPFIND(self):
                body=b'<d:multistatus xmlns:d="DAV:"><d:response><d:href>/dav/</d:href><d:propstat><d:prop><d:displayname>dav</d:displayname><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat></d:response><d:response><d:href>/dav/a.txt</d:href><d:propstat><d:prop><d:displayname>a.txt</d:displayname><d:getlastmodified>Wed, 01 Jan 2025 00:00:00 GMT</d:getlastmodified></d:prop></d:propstat></d:response></d:multistatus>'
                self.send_response(207); self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)
        server=self.server(SelfDAV); entries=WebDAV(f'http://127.0.0.1:{server.server_port}/dav','','').list('')
        self.assertEqual([x['name'] for x in entries],['a.txt'])
        from src.service import _sort_entries
        rows=[{'name':'a','modified':'Wed, 01 Jan 2025 00:00:00 GMT'},{'name':'b','modified':'Wed, 01 Jan 2026 00:00:00 GMT'}]
        self.assertEqual(_sort_entries(rows,'modified','desc')[0]['name'],'b')

    def test_encoded_import_paths_rejected_before_download_and_browse(self):
        server=self.server(DAVHandler)
        tmp_context=tempfile.TemporaryDirectory(); self.addCleanup(tmp_context.cleanup)
        storage=Path(tmp_context.name); store=Store(self.config(storage)); self.addCleanup(store.db.close)
        store.execute('INSERT INTO sources(id,name,url,username,password,root,created_at) VALUES(?,?,?,?,?,?,?)',('s','mock',f'http://127.0.0.1:{server.server_port}/dav','',_crypt('','test-key'),'root',time.time()))
        importer=Importer(store); self.addCleanup(importer.executor.shutdown,True)
        variants=['%2e%2e/secret.txt','a/%2e%2e/%2e%2e/secret.txt','..%2fsecret.txt']
        for index,path in enumerate(variants):
            job=f'encoded-{index}'; now=time.time(); store.execute("INSERT INTO jobs(id,source_id,status,created_at,updated_at) VALUES(?,?,?,?,?)",(job,'s','queued',now,now))
            importer._run(job,store.db.execute('SELECT * FROM sources WHERE id=?',('s',)).fetchone(),[path],False)
            row=store.db.execute('SELECT status,log FROM jobs WHERE id=?',(job,)).fetchone()
            self.assertEqual(row['status'],'failed'); self.assertIn('\u8def\u5f84',row['log'])
        self.assertFalse(any(path.startswith('GET ') or path.endswith('.txt') for path in DAVHandler.paths))
        handler,api_store,api_importer=create_app(self.config(storage/'api')); self.addCleanup(api_store.db.close)
        api_store.execute('INSERT INTO sources(id,name,url,username,password,root,created_at) VALUES(?,?,?,?,?,?,?)',('s','mock',f'http://127.0.0.1:{server.server_port}/dav','',_crypt('','test-key'),'root',time.time()))
        app=App(('127.0.0.1',0),handler); threading.Thread(target=app.serve_forever,daemon=True).start(); self.addCleanup(app.server_close); self.addCleanup(app.shutdown); self.addCleanup(api_importer.executor.shutdown,True)
        with self.assertRaises(error.HTTPError) as raised:
            request.urlopen(f'http://127.0.0.1:{app.server_port}/webdav-import/api/sources/s/browse?path=%2e%2e%2fsecret.txt')
        self.assertEqual(raised.exception.code,400)
        self.assertFalse(any(path.endswith('secret.txt') for path in DAVHandler.paths))

    def test_import_paths_cannot_escape_root(self):
        tmp_context=tempfile.TemporaryDirectory(); self.addCleanup(tmp_context.cleanup)
        storage=Path(tmp_context.name); store=Store(self.config(storage)); self.addCleanup(store.db.close)
        store.execute('INSERT INTO sources(id,name,url,username,password,root,created_at) VALUES(?,?,?,?,?,?,?)',('s','mock','http://127.0.0.1:1/dav','',_crypt('','test-key'),'root',time.time()))
        importer=Importer(store); self.addCleanup(importer.executor.shutdown,True)
        store.execute("INSERT INTO jobs(id,source_id,status,created_at,updated_at) VALUES(?,?,?,?,?)",('job','s','queued',time.time(),time.time()))
        importer._run('job',store.db.execute('SELECT * FROM sources').fetchone(),['../outside.txt'],False)
        self.assertEqual(store.db.execute("SELECT status FROM jobs WHERE id='job'").fetchone()[0],'failed')

if __name__=='__main__': unittest.main()


