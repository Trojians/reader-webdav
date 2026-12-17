"""Reader legacy storage WebDAV importer and reverse proxy."""
from __future__ import annotations
import base64, concurrent.futures, gzip, hashlib, hmac, http.client, http.server, ipaddress, json, os, re, select, shutil, socket, sqlite3, tempfile, threading, time, urllib.parse, urllib.request, uuid, zipfile, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from dataclasses import dataclass
from typing import Any
from xml.etree import ElementTree as ET

ALLOWED_EXTENSIONS={".txt",".epub",".mobi",".zip",".rar"}
CHAPTER_RE=re.compile(r"^\s*(?:(?:\u7b2c\s*)?(?:[0-9\u96f6\u4e00\u4e8c\u4e09\u56db\u4e94\u516d\u4e03\u516b\u4e5d\u5341\u767e\u5343\u4e07]+)\s*[\u7ae0\u8282\u56de\u5377\u7bc7]|chapter\s+\d+)", re.I)
AD_RE=re.compile(r"(?i)(\u672c\u7ae0\u672a\u5b8c|\u8bf7\u6536\u85cf|\u624b\u673a\u7528\u6237\u8bf7\u6d4f\u89c8|\u6700\u65b0\u7f51\u5740|https?://|www\.)")
HOP_HEADERS={"connection","keep-alive","proxy-authenticate","proxy-authorization","te","trailer","transfer-encoding","upgrade"}
# Chapter pattern copied from an existing Reader loc_book bookshelf entry.
LOC_BOOK_TOC_REGEX=r"(?<=["+"\u3000"+r"\s])(?:序章|序言|卷首语|扉页|楔子|正文(?!完|结)|终章|后记|尾声|番外|第?\s{0,4}[\d〇零一二两三四五六七八九十百千万壹贰叁肆伍陆柒捌玖拾佰仟]+?\s{0,4}(?:章|节(?!课)|卷|集(?![合和])|部(?![分赛游])|篇(?!张))).{0,30}$"
LOC_BOOK_FIELDS={"canUpdate","cbz","charset","coverUrl","customCoverUrl","customIntro","customTag","displayCover","displayIntro","durChapterIndex","durChapterPos","durChapterTime","durChapterTitle","group","intro","isInShelf","kind","lastCheckCount","lastCheckError","lastCheckTime","latestChapterTime","latestChapterTitle","localEpub","localPdf","name","order","origin","originName","originOrder","pdf","readConfig","splitLongChapter","tocUrl","totalChapterNum","type","useReplaceRule","variable","wordCount","author","bookUrl"}

@dataclass
class AppConfig:
    storage: Path=Path(os.getenv("READER_STORAGE","/storage")); db: Path=Path(os.getenv("READER_DB","/storage/webdav-import/state.sqlite3"))
    max_file_size:int=int(os.getenv("MAX_FILE_SIZE",str(512*1024*1024))); workers:int=max(1,int(os.getenv("IMPORT_WORKERS","2")))
    scan_interval:int=int(os.getenv("SCAN_INTERVAL_SECONDS","0")); encryption_key:str=os.getenv("CREDENTIAL_KEY","change-me-local-only")
    webhook_url:str=os.getenv("IMPORT_WEBHOOK_URL",""); auth_username:str=os.getenv("READER_AUTH_USERNAME",""); auth_password:str=os.getenv("READER_AUTH_PASSWORD","")
    require_auth:bool=os.getenv("READER_REQUIRE_AUTH","0")=="1"; allow_private_webdav:bool=os.getenv("ALLOW_PRIVATE_WEBDAV","1")=="1"
    auto_restart_reader:bool=os.getenv("AUTO_RESTART_READER","1")=="1"; backend_url:str=os.getenv("READER_BACKEND_URL","http://127.0.0.1:8081")
    restart_signal:Path=Path(os.getenv("READER_RESTART_SIGNAL","/tmp/reader-restart"))
    backup_interval:int=int(os.getenv("BACKUP_INTERVAL_SECONDS","0")); backup_source_ids:str=os.getenv("BACKUP_SOURCE_IDS",""); backup_path:str=os.getenv("BACKUP_PATH","reader-backup.json")

def _crypt(value:str,key:str)->str:
    salt=os.urandom(16); plain=value.encode(); stream=hashlib.pbkdf2_hmac("sha256",key.encode(),salt,120000,dklen=max(1,len(plain))); cipher=bytes(a^b for a,b in zip(plain,stream)); tag=hmac.new(key.encode(),salt+cipher,hashlib.sha256).digest()[:16]; return base64.urlsafe_b64encode(salt+tag+cipher).decode()
def _decrypt(value:str,key:str)->str:
    if isinstance(value,bytes): value=value.decode("ascii")
    raw=base64.urlsafe_b64decode(value); salt,tag,cipher=raw[:16],raw[16:32],raw[32:]; expected=hmac.new(key.encode(),salt+cipher,hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(tag,expected): raise ValueError("credential authentication failed")
    stream=hashlib.pbkdf2_hmac("sha256",key.encode(),salt,120000,dklen=max(1,len(cipher))); return bytes(a^b for a,b in zip(cipher,stream)).decode()
def _safe_name(name:str)->str:
    name=Path(urllib.parse.unquote(str(name))).name; name=re.sub(r'[\x00-\x1f<>:"/\\|?*]',"_",name).strip(" ."); return name[:240] or "unnamed"
def _safe_join(root:Path,relative:str)->Path:
    base=root.resolve(); candidate=(base/relative).resolve()
    if candidate!=base and base not in candidate.parents: raise ValueError("path escapes storage root")
    return candidate
def _user_error(error):
    message=str(error)
    if message in {"source not found","source not found or disabled"}: return "\u6765\u6e90\u4e0d\u5b58\u5728\u6216\u5df2\u7981\u7528"
    if "RAR" in message: return "\u4e0d\u652f\u6301 RAR\uff0c\u8bf7\u5148\u89e3\u538b\u4e3a TXT \u6216 ZIP"
    if "size limit" in message or "file exceeds" in message or "archive contents exceed" in message: return "\u6587\u4ef6\u8d85\u8fc7\u5927\u5c0f\u9650\u5236"
    if "backup" in message and "path" in message: return "\u5907\u4efd\u8def\u5f84\u975e\u6cd5"
    return message

def _parse_interval(value):
    if value in (None, ""): return 0
    try: result=int(value)
    except (TypeError,ValueError): raise ValueError("\u626b\u63cf\u95f4\u9694\u5fc5\u987b\u662f\u975e\u8d1f\u6574\u6570")
    if result<0: raise ValueError("\u626b\u63cf\u95f4\u9694\u5fc5\u987b\u662f\u975e\u8d1f\u6574\u6570")
    return result

def _normalize_remote_path(value):
    """Return a stable source-relative path and reject traversal after decoding."""
    current=str(value or "")
    while True:
        decoded=urllib.parse.unquote(current)
        if decoded == current:
            break
        current=decoded
    current=current.replace("\\", "/")
    parts=[part for part in current.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        raise ValueError("\u8def\u5f84\u8d8a\u754c")
    return "/".join(parts)

def _safe_remote_path(value):
    value=str(value or "").replace("\\","/")
    if ".." in value.split("/"): raise ValueError("\u5907\u4efd\u8def\u5f84\u975e\u6cd5")
    return value.lstrip("/") or "reader-backup.json"

def _validate_url(url:str,allow_private:bool=True):
    parsed=urllib.parse.urlparse(url)
    if parsed.scheme not in {"http","https"} or not parsed.hostname: raise ValueError("WebDAV URL must use http or https")
    if not allow_private:
        host=parsed.hostname
        try: addresses={ipaddress.ip_address(host)}
        except ValueError:
            try: addresses={ipaddress.ip_address(x[4][0]) for x in socket.getaddrinfo(host,parsed.port or 443)}
            except OSError as exc: raise ValueError("WebDAV host cannot be resolved") from exc
        if any(a.is_private or a.is_loopback or a.is_link_local or a.is_reserved for a in addresses): raise ValueError("WebDAV host resolves to a private or reserved address")
    return url.rstrip("/")

class WebDAV:
    def __init__(self,url,username,password,timeout=30,allow_private=True): self.url=_validate_url(url,allow_private); self.username=username; self.password=password; self.timeout=timeout
    def _request(self,method,path="",data=None,headers=None):
        target=self.url+"/"+urllib.parse.quote(urllib.parse.unquote(path.lstrip("/")),safe="/"); req=urllib.request.Request(target,data=data,method=method,headers=headers or {}); manager=urllib.request.HTTPPasswordMgrWithDefaultRealm(); manager.add_password(None,self.url,self.username,self.password)
        opener=urllib.request.build_opener(urllib.request.HTTPDigestAuthHandler(manager),urllib.request.HTTPBasicAuthHandler(manager))
        return opener.open(req,timeout=self.timeout)
    def list(self,path=""):
        body=b'<d:propfind xmlns:d="DAV:"><d:prop><d:displayname/><d:getcontentlength/><d:getlastmodified/><d:resourcetype/></d:prop></d:propfind>'
        request_path=path.strip("/")
        with self._request("PROPFIND",request_path + ("/" if request_path else ""),body,{"Depth":"1","Content-Type":"application/xml"}) as response: root=ET.fromstring(response.read())
        result=[]
        requested="/" + request_path.strip("/")
        for item in root:
            href=next((x.text for x in item.iter() if x.tag.endswith("href")),None)
            if not href: continue
            props={x.tag.rsplit("}",1)[-1]:x for x in item.iter()}; length=props.get("getcontentlength")
            href_path=urllib.parse.unquote(urllib.parse.urlparse(href).path); base_path=urllib.parse.unquote(urllib.parse.urlparse(self.url).path).rstrip("/")
            if base_path and (href_path==base_path or href_path.startswith(base_path+"/")): href_path=href_path[len(base_path):]
            relative=href_path.strip("/")
            if relative == requested.strip("/"):
                continue
            result.append({"href":relative,"name":_safe_name(props.get("displayname").text if props.get("displayname") is not None else href),"size":int(length.text or 0) if length is not None else 0,"modified":props.get("getlastmodified").text if props.get("getlastmodified") is not None else "","directory":any(x.tag.endswith("collection") for x in item.iter())})
        return result
    def browse(self,path=""): return [x for x in self.list(path) if x["directory"] or Path(x["name"]).suffix.lower() in ALLOWED_EXTENSIONS]
    def download(self,path,destination,resume_from=0,max_size=None):
        try: response=self._request("GET",path,headers={"Range":f"bytes={resume_from}-"} if resume_from else {})
        except urllib.error.HTTPError as error:
            if resume_from and error.code==416:return resume_from
            raise
        append=bool(resume_from and getattr(response,"status",200)==206); total=resume_from if append else 0
        try:
            with response,destination.open("ab" if append else "wb") as out:
                while chunk:=response.read(1024*1024):
                    total += len(chunk)
                    if max_size is not None and total > max_size: raise ValueError("\u6587\u4ef6\u8d85\u8fc7\u5927\u5c0f\u9650\u5236")
                    out.write(chunk)
        except ValueError:
            destination.unlink(missing_ok=True)
            raise
        return total
    def upload(self,path,source):
        with source.open("rb") as stream:self._request("PUT",path,stream.read(),{"Content-Type":"application/json"}).close()
    def mkdir(self,path):self._request("MKCOL",path).close()
    def move(self,source,destination):
        target=self.url+"/"+urllib.parse.quote(urllib.parse.unquote(destination.lstrip("/")),safe="/"); self._request("MOVE",source,headers={"Destination":target,"Overwrite":"F"}).close()

class Store:
    def __init__(self,config):
        self.config=config; config.storage.mkdir(parents=True,exist_ok=True); config.db.parent.mkdir(parents=True,exist_ok=True); self.db=sqlite3.connect(config.db,check_same_thread=False); self.db.row_factory=sqlite3.Row; self.lock=threading.RLock(); self.db.executescript("""PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS sources(id TEXT PRIMARY KEY,name TEXT NOT NULL,url TEXT NOT NULL,username TEXT,password TEXT NOT NULL,root TEXT NOT NULL DEFAULT '',enabled INTEGER NOT NULL DEFAULT 1,readonly INTEGER NOT NULL DEFAULT 0,scan_interval INTEGER NOT NULL DEFAULT 0,created_at REAL NOT NULL,move_after_import INTEGER NOT NULL DEFAULT 0); CREATE TABLE IF NOT EXISTS books(id TEXT PRIMARY KEY,source_id TEXT,source_path TEXT,filename TEXT NOT NULL,size INTEGER NOT NULL,sha256 TEXT NOT NULL,status TEXT NOT NULL,imported_path TEXT,created_at REAL NOT NULL,updated_at REAL NOT NULL); CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,source_id TEXT,status TEXT NOT NULL,total INTEGER NOT NULL DEFAULT 0,done INTEGER NOT NULL DEFAULT 0,failed INTEGER NOT NULL DEFAULT 0,log TEXT NOT NULL DEFAULT '',created_at REAL NOT NULL,updated_at REAL NOT NULL);"""); cols={r[1] for r in self.db.execute("PRAGMA table_info(sources)")};
        if "move_after_import" not in cols:self.db.execute("ALTER TABLE sources ADD COLUMN move_after_import INTEGER NOT NULL DEFAULT 0")
        self.db.commit()
    def execute(self,sql,args=()):
        with self.lock: cur=self.db.execute(sql,args); self.db.commit(); return cur

def _text_score(value):
    common=sum(value.count(ch) for ch in "\u7684\u4e86\u4e00\u662f\u5728\u4e0d\u6709\u6211\u4eba\u4e2d\u6587\u6d4b\u8bd5\u7e41\u9ad4\u7ae0\u7bc0\u4f5c\u8005\u5c0f\u8aac\u95b1\u8b80\u958b\u59cb\u6b63\u6587")
    cjk=sum(0x3400 <= ord(ch) <= 0x9fff for ch in value)
    controls=sum(1 for ch in value if (ord(ch)<32 and ch not in "\r\n\t") or 0xE000 <= ord(ch) <= 0xF8FF)
    return common*8+cjk-controls*5-value.count("\ufffd")*20

def decode_text(data):
    """Decode common ebook encodings without letting permissive codecs win."""
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig").lstrip("\ufeff")
    if data.startswith(b"\xff\xfe"):
        return data.decode("utf-16-le").lstrip("\ufeff")
    if data.startswith(b"\xfe\xff"):
        return data.decode("utf-16-be").lstrip("\ufeff")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    # Consider BOM-less UTF-16 only when its byte layout strongly resembles it.
    utf16_candidates=[]
    if len(data) >= 4:
        even_zero=sum(1 for x in data[0::2] if x == 0) / max(1, len(data[0::2]))
        odd_zero=sum(1 for x in data[1::2] if x == 0) / max(1, len(data[1::2]))
        if max(even_zero, odd_zero) >= 0.05 and max(even_zero, odd_zero) >= 2.5 * min(even_zero, odd_zero):
            for encoding in ("utf-16-le", "utf-16-be"):
                try:
                    value=data.decode(encoding)
                    utf16_candidates.append((_text_score(value), value))
                except UnicodeDecodeError:
                    pass
    if utf16_candidates:
        best=max(utf16_candidates,key=lambda item:item[0])
        if best[0] > 0:
            return best[1].lstrip("\ufeff")
    candidates=[]
    for encoding in ("gb18030", "big5"):
        try:
            value=data.decode(encoding)
            candidates.append((_text_score(value), value))
        except UnicodeDecodeError:
            pass
    if candidates:
        return max(candidates,key=lambda item:item[0])[1].lstrip("\ufeff")
    return data.decode("utf-8", errors="replace").lstrip("\ufeff")
def preprocess_txt(data,filename=""):
    lines=[]
    for line in decode_text(data).replace("\r\n","\n").replace("\r","\n").splitlines():
        line=line.rstrip()
        if line and not AD_RE.search(line):
            if CHAPTER_RE.match(line):lines.append("")
            lines.append(line)
            if CHAPTER_RE.match(line):lines.append("")
    return ("\n".join(lines).strip()+"\n").encode()
def preprocess_txt_file(source,destination):
    destination.write_bytes(preprocess_txt(source.read_bytes(),source.name)); return sum(1 for line in destination.read_text(encoding="utf-8").splitlines() if CHAPTER_RE.match(line))
def extract_archive(path,output,max_size):
    if path.suffix.lower()==".rar": raise ValueError("RAR preprocessing is unavailable; extract it to TXT or ZIP first")
    if path.suffix.lower()!=".zip":return []
    output.mkdir(parents=True,exist_ok=True); extracted=[]
    total=0
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            if info.is_dir() or Path(info.filename).suffix.lower()!=".txt":continue
            if info.file_size>max_size or total+info.file_size>max_size:raise ValueError("archive contents exceed size limit")
            target=_safe_join(output,_safe_name(info.filename))
            written=0; exceeded=False
            with archive.open(info) as source,target.open("wb") as dest:
                while chunk:=source.read(1024*1024):
                    written += len(chunk); total += len(chunk)
                    if written>max_size or total>max_size:
                        exceeded=True; break
                    dest.write(chunk)
            if exceeded:
                target.unlink(missing_ok=True)
                raise ValueError("archive contents exceed size limit")
            extracted.append(target)
    return extracted
def _book_identity(filename):
    stem=Path(filename).stem.strip()
    author_match=re.search(r"(?:作者|author)\s*[:：]\s*(.+)$",stem,re.I)
    if author_match:
        author=author_match.group(1).strip(); stem=stem[:author_match.start()].strip()
        stem=re.sub(r"\s*[（(].*?[）)]\s*$","",stem).strip()
        return stem.strip(" \u300a\u300b\u300e\u300f") or "untitled", author or "佚名"
    stem=re.sub(r"\s*[\u0028\uff08]?\s*\d+\s*[-\uff0d\u81f3\u5230]\s*\d+\s*(?:\u7ae0|\u8282|chapter|chapters)?\s*[\u0029\uff09]?.*$", "", stem, flags=re.I).strip()
    stem=re.sub(r"\s*[\u0028\uff08]?\s*\d+\s*(?:\u7ae0|\u8282|chapter|chapters)\s*[\u0029\uff09]?.*$", "", stem, flags=re.I).strip()
    stem=re.sub(r"\s*[\u0028\uFF08]\s*(?:\d+\s*[-\uFF0D\u81F3\u5230]\s*\d+\s*\u7AE0|\u7CBE\u6821\u7248[^\u0029\uFF09]*)[\u0029\uFF09]\s*$", "", stem).strip()
    match=re.match(r"^[\u300a\u300e](.+?)[\u300b\u300f]\s*(?:(?:\u4F5C\u8005|author)[:\uFF1A]?\s*)?(.+)$", stem, flags=re.I)
    if match:return match.group(1).strip(),match.group(2).strip() or "佚名"
    for sep in (" - ","_",":"):
        if sep in stem:
            title,author=stem.split(sep,1); author=author.strip()
            return title.strip(" \u300a\u300b\u300e\u300f ") or "untitled",author if author and author!="作者" else "佚名"
    return stem.strip(" \u300a\u300b\u300e\u300f ") or "untitled","佚名"

class ReaderLibrary:
    def __init__(self,storage):self.storage=storage; self.path=storage/"data"/"default"/"bookshelf.json"; self.lock=threading.RLock(); self._repair_toc()
    def _repair_toc(self):
        try:books=self.load()
        except Exception:return
        changed=False
        for b in books:
            toc=b.get("tocUrl") or ""
            fixed=toc.replace("\\u3000","\u3000").replace("\\\\","\\")
            if fixed!=toc:b["tocUrl"]=fixed;changed=True
        if changed:self._write(books)
    def load(self):
        if not self.path.exists():return []
        value=json.loads(self.path.read_text(encoding="utf-8")); return value if isinstance(value,list) else []
    def _write(self,books):
        self.path.parent.mkdir(parents=True,exist_ok=True)
        if self.path.exists():shutil.copy2(self.path,self.path.with_name(f"bookshelf.json.bak-{time.strftime('%Y%m%d%H%M%S')}-{time.time_ns()%1000000:06d}"))
        backups=sorted(self.path.parent.glob("bookshelf.json.bak-*"),key=lambda p:p.stat().st_mtime,reverse=True)
        for old in backups[5:]:old.unlink(missing_ok=True)
        fd,temp=tempfile.mkstemp(prefix="bookshelf.",suffix=".tmp",dir=self.path.parent)
        try:
            with os.fdopen(fd,"w",encoding="utf-8") as out:json.dump(books,out,ensure_ascii=False,indent=2);out.write("\n");out.flush();os.fsync(out.fileno())
            os.replace(temp,self.path)
        finally:
            if os.path.exists(temp):os.unlink(temp)
    def import_file(self,source,filename,replace=False):
        title,author=_book_identity(filename); target_dir=_safe_join(self.storage/"data"/"default",_safe_name(f"{title}_{author}")); target_dir.mkdir(parents=True,exist_ok=True); target=_safe_join(target_dir,_safe_name(filename)); digest=hashlib.sha256(source.read_bytes()).hexdigest()
        with self.lock:
            books=self.load(); same=next((b for b in books if b.get("name")==title and b.get("author")==author),None); old_path=None
            if same and same.get("bookUrl"):old_path=self.storage/str(same["bookUrl"]).replace("storage/", "",1)
            old_hash=hashlib.sha256(old_path.read_bytes()).hexdigest() if old_path and old_path.exists() else None
            comparable=digest
            if source.suffix.lower()==".txt":comparable=hashlib.sha256(preprocess_txt(source.read_bytes(),filename)).hexdigest()
            if same and old_path and old_path.exists() and source.suffix.lower()==".txt":old_hash=hashlib.sha256(preprocess_txt(old_path.read_bytes(),old_path.name)).hexdigest()
            if same and old_hash==comparable:return {"action":"skipped","entry":same}
            if same and not replace:title=f"{title}\uFF08\u526F\u672C\uFF09";target_dir=_safe_join(self.storage/"data"/"default",_safe_name(f"{title}_{author}"));target_dir.mkdir(parents=True,exist_ok=True);target=_safe_join(target_dir,_safe_name(filename));same=None
            staged=target.with_name(target.name+".importing"); chapters=preprocess_txt_file(source,staged) if source.suffix.lower()==".txt" else 0
            if source.suffix.lower()==".rar": raise ValueError("RAR preprocessing is unavailable; extract it to TXT or ZIP first")
            if source.suffix.lower()!=".txt":shutil.copyfile(source,staged)
            os.replace(staged,target); relative=Path(os.path.relpath(target, self.storage)).as_posix(); book_url=f"storage/{relative}"; now_ms=int(time.time()*1000)
            processed=decode_text(target.read_bytes()) if target.suffix.lower()==".txt" else ""
            chapter_titles=[line.strip() for line in processed.splitlines() if CHAPTER_RE.match(line)]
            defaults={"canUpdate":False,"cbz":False,"charset":"UTF-8","coverUrl":None,"customCoverUrl":None,"customIntro":None,"customTag":None,"displayCover":None,"displayIntro":None,"durChapterIndex":0,"durChapterPos":0,"durChapterTime":now_ms,"durChapterTitle":None,"group":0,"intro":None,"isInShelf":True,"kind":None,"lastCheckCount":0,"lastCheckError":None,"lastCheckTime":now_ms,"latestChapterTime":now_ms,"latestChapterTitle":chapter_titles[-1] if chapter_titles else "","localEpub":target.suffix.lower()==".epub","localPdf":target.suffix.lower()==".pdf","name":title,"order":0,"origin":"loc_book","originName":book_url,"originOrder":0,"pdf":False,"readConfig":None,"splitLongChapter":False,"tocUrl":LOC_BOOK_TOC_REGEX,"totalChapterNum":chapters,"type":0,"useReplaceRule":True,"variable":None,"wordCount":None,"author":author,"bookUrl":book_url}
            entry=dict(defaults if not same else {**defaults,**same}); entry.update({"name":title,"author":author,"bookUrl":book_url,"originName":book_url,"origin":"loc_book","tocUrl":LOC_BOOK_TOC_REGEX,"totalChapterNum":chapters or entry.get("totalChapterNum",0),"latestChapterTitle":chapter_titles[-1] if chapter_titles else "","latestChapterTime":now_ms,"lastCheckTime":now_ms});
            if same: books[books.index(same)]=entry
            else: books.append(entry)
            self._write(books); return {"action":"replaced" if same else "imported","entry":entry}

class Importer:
    def __init__(self,store):
        self.store=store; self.config=store.config; self.library=ReaderLibrary(store.config.storage); self.executor=concurrent.futures.ThreadPoolExecutor(max_workers=self.config.workers); self._stop=threading.Event(); self._last_scans={}
        threading.Thread(target=self._scan_loop, daemon=True).start()
        if self.config.backup_interval>0:threading.Thread(target=self._backup_loop,daemon=True).start()
    def _scan_loop(self):
        while not self._stop.wait(1):
            now=time.time()
            try: rows=list(self.store.db.execute("SELECT id,scan_interval FROM sources WHERE enabled=1 AND scan_interval>0"))
            except sqlite3.ProgrammingError: return
            for row in rows:
                if now-self._last_scans.get(row["id"],0)>=row["scan_interval"]:
                    self._last_scans[row["id"]]=now
                    try:self.start(row["id"])
                    except Exception:pass
    def backup(self,source_id,path=None):
        source=self.store.db.execute("SELECT * FROM sources WHERE id=?",(source_id,)).fetchone()
        if not source:raise ValueError("backup source not found")
        if source["readonly"]:raise ValueError("无法向只读 WebDAV 来源写入备份")
        dav=WebDAV(source["url"],source["username"] or "",_decrypt(source["password"],self.config.encryption_key),allow_private=self.config.allow_private_webdav)
        backup=self.config.storage/"webdav-import"/"reader-backup.json";backup.parent.mkdir(parents=True,exist_ok=True);backup.write_text(json.dumps({"bookshelf":self.library.load()},ensure_ascii=False),encoding="utf-8");dav.upload(_safe_remote_path(path or self.config.backup_path),backup)
    def _backup_loop(self):
        while not self._stop.wait(max(1,self.config.backup_interval)):
            for source_id in (x.strip() for x in self.config.backup_source_ids.split(",") if x.strip()):
                try:self.backup(source_id)
                except Exception:pass
    def _files(self,dav,root,allowed,seen=None):
        seen=seen or set()
        if root in seen or len(seen)>=10000:return []
        seen.add(root);found=[]
        for item in dav.list(root):
            if item["directory"]:found.extend(self._files(dav,item["href"],allowed,seen))
            elif Path(item["name"]).suffix.lower() in allowed and item["size"]<=self.config.max_file_size:found.append(item)
        return found
    def start(self,source_id,paths=None,replace=False):
        source=self.store.db.execute("SELECT * FROM sources WHERE id=? AND enabled=1",(source_id,)).fetchone()
        if not source:raise ValueError("source not found or disabled")
        job=str(uuid.uuid4());now=time.time();self.store.execute("INSERT INTO jobs(id,source_id,status,created_at,updated_at) VALUES(?,?,?,?,?)",(job,source_id,"queued",now,now));self.executor.submit(self._run,job,source,paths,replace);return job
    def _run(self,job,source,paths,replace):
        try:
            dav=WebDAV(source["url"],source["username"] or "",_decrypt(source["password"],self.config.encryption_key),allow_private=self.config.allow_private_webdav)
            root=source["root"].strip("/")
            if paths:
                files=[]
                for path in paths:
                    clean=_normalize_remote_path(path)
                    if root and clean!=root and not clean.startswith(root+"/"):
                        raise ValueError("\u5bfc\u5165\u8def\u5f84\u8d85\u51fa\u6765\u6e90\u6839\u76ee\u5f55")
                    files.append({"href":clean,"name":_safe_name(clean.rsplit("/",1)[-1]),"size":0})
            else: files=self._files(dav,root,ALLOWED_EXTENSIONS)
            self.store.execute("UPDATE jobs SET status='running',total=?,updated_at=? WHERE id=?",(len(files),time.time(),job))
            successful=[]
            for item in files:
                try:
                    action=self._one(source,dav,item,replace)
                    self.store.execute("UPDATE jobs SET done=done+1,updated_at=? WHERE id=?",(time.time(),job))
                    if action in {"imported","replaced"}:
                        successful.append(item)
                        label="\u5df2\u66ff\u6362" if action=="replaced" else "\u5df2\u5bfc\u5165"
                        self.store.execute("UPDATE jobs SET log=substr(log||?,1,12000) WHERE id=?",(f"{item['name']}: {label}\n",job))
                    else: self.store.execute("UPDATE jobs SET log=substr(log||?,1,12000) WHERE id=?",(f"{item['name']}: \u5df2\u8df3\u8fc7\uff0c\u672a\u79fb\u52a8\u6e90\u6587\u4ef6\u3002\n",job))
                except Exception as error:self.store.execute("UPDATE jobs SET failed=failed+1,log=substr(log||?,1,12000),updated_at=? WHERE id=?",(f"{item['name']}: {_user_error(error)}\uff1b\u672a\u79fb\u52a8\u3002\n",time.time(),job))
            if source["move_after_import"]:
                if source["readonly"]: self.store.execute("UPDATE jobs SET log=substr(log||?,1,12000) WHERE id=?",("\u53ea\u8bfb\u6765\u6e90\uff1a\u5df2\u8df3\u8fc7\u5bfc\u5165\u540e\u79fb\u52a8\u3002\n",job))
                else:
                    moved_dir=False
                    for item in successful:
                        try:
                            if not moved_dir: dav.mkdir("\u5df2\u5bfc\u5165"); moved_dir=True
                            dav.move(item["href"],"\u5df2\u5bfc\u5165/"+item["href"].rsplit("/",1)[-1])
                        except Exception as error:self.store.execute("UPDATE jobs SET log=substr(log||?,1,12000) WHERE id=?",(f"{item['name']}：移动失败：{_user_error(error)}\n",job))
            self.store.execute("UPDATE jobs SET status='done',updated_at=? WHERE id=?",(time.time(),job))
            if self.config.auto_restart_reader:self.config.restart_signal.parent.mkdir(parents=True,exist_ok=True);self.config.restart_signal.touch()
            if self.config.webhook_url:
                payload=json.dumps({"title":"Import complete","body":f"Import finished for {source['name']}","group":"reader-webdav"}).encode(); urllib.request.urlopen(urllib.request.Request(self.config.webhook_url,payload,{"Content-Type":"application/json"}),timeout=10).close()
        except Exception as error:self.store.execute("UPDATE jobs SET status='failed',log=substr(log||?,1,12000),updated_at=? WHERE id=?",(str(error),time.time(),job))
    def _one(self,source,dav,item,replace):
        work=self.config.storage/"webdav-import"/"downloads"/hashlib.sha256((source["id"]+":"+item["href"]).encode()).hexdigest();work.mkdir(parents=True,exist_ok=True);name=_safe_name(item["name"]);partial=work/(name+".partial");final=work/name
        for attempt in range(3):
            try:dav.download(item["href"],partial,partial.stat().st_size if partial.exists() else 0,self.config.max_file_size);break
            except ValueError: raise
            except Exception:
                if attempt==2:raise
                time.sleep(2**attempt)
        if partial.stat().st_size>self.config.max_file_size: partial.unlink(missing_ok=True); raise ValueError("\u6587\u4ef6\u8d85\u8fc7\u5927\u5c0f\u9650\u5236")
        os.replace(partial,final);digest=hashlib.sha256(final.read_bytes()).hexdigest();size=final.stat().st_size
        duplicate=self.store.db.execute("SELECT * FROM books WHERE filename=? AND size=? AND sha256=? ORDER BY updated_at DESC LIMIT 1",(name,size,digest)).fetchone()
        if duplicate:
            imported=duplicate["imported_path"] or ""
            if any(str(book.get("bookUrl","")).replace("storage/", "", 1)==imported for book in self.library.load()):return
        if final.suffix.lower() == ".rar":
            raise ValueError("\u4e0d\u652f\u6301 RAR\uff0c\u8bf7\u5148\u89e3\u538b\u4e3a TXT \u6216 ZIP")
        import_targets = extract_archive(final, work / "extracted", self.config.max_file_size) if final.suffix.lower() == ".zip" else [final]
        actions=[]
        for target in import_targets:
            result=self.library.import_file(target, target.name, replace)
            actions.append(result["action"])
            now=time.time(); imported=result["entry"].get("bookUrl","").replace("storage/", "", 1)
            self.store.execute("INSERT OR REPLACE INTO books VALUES(?,?,?,?,?,?,?,?,?,?)",(str(uuid.uuid4()),source["id"],item["href"],target.name,size,digest,result["action"],imported,now,now))
        return "replaced" if "replaced" in actions else ("imported" if "imported" in actions else "skipped")

def _sort_entries(entries,field="name",direction="asc"):
    if field not in {"name","size","modified"}: field="name"
    reverse=str(direction).lower()=="desc"
    def key(item):
        if field=="modified":
            value=item.get(field) or ""
            try:return parsedate_to_datetime(value).timestamp()
            except (TypeError,ValueError,OverflowError):
                try:return datetime.datetime.fromisoformat(value.replace("Z","+00:00")).timestamp()
                except (TypeError,ValueError,OverflowError):return 0
        return (item.get(field) or "").lower() if field=="name" else item.get(field,0)
    return sorted(entries,key=key,reverse=reverse)

def _read_chunked(stream):
    chunks=[]
    while True:
        line=stream.readline(65537)
        if not line or len(line)>65536: raise ValueError("invalid chunked request")
        size=int(line.split(b";",1)[0].strip(),16)
        if size==0:
            while stream.readline(65537) not in (b"\r\n",b"\n",b""): pass
            return b"".join(chunks)
        block=stream.read(size)
        if len(block)!=size or stream.read(2)!=b"\r\n": raise ValueError("invalid chunked request")
        chunks.append(block)

def _spool_chunked(stream):
    temp=tempfile.NamedTemporaryFile(prefix="webdav-request-",delete=False)
    size=0
    try:
        while True:
            line=stream.readline(65537)
            if not line or len(line)>65536: raise ValueError("invalid chunked request")
            length=int(line.split(b";",1)[0].strip(),16)
            if length==0:
                while stream.readline(65537) not in (b"\r\n",b"\n",b""): pass
                break
            remaining=length
            while remaining:
                block=stream.read(min(1024*1024,remaining))
                if not block: raise ValueError("invalid chunked request")
                temp.write(block); size += len(block); remaining -= len(block)
            if stream.read(2)!=b"\r\n": raise ValueError("invalid chunked request")
        temp.close(); return temp.name,size
    except Exception:
        temp.close(); os.unlink(temp.name); raise

def _forward_headers(headers,preserve_upgrade=False):
    connection_tokens={token.strip().lower() for value in headers.get_all("Connection",[]) for token in value.split(",")}
    allowed_hop={"connection","upgrade"} if preserve_upgrade else set()
    return {k:v for k,v in headers.items() if k.lower()!="host" and (k.lower() in allowed_hop or (k.lower() not in HOP_HEADERS and k.lower() not in connection_tokens))}

class App(http.server.ThreadingHTTPServer):allow_reuse_address=True
def _inject_html(body,content_type):
    if "text/html" not in content_type.lower() or b"/webdav-import/" in body:return body
    text=body.decode("utf-8",errors="replace"); button='<script>(function(){var ID="webdav-import-btn";function ensure(){if(document.getElementById(ID))return;var els=document.querySelectorAll("button,a,[role=button],.setting-btn,span,div,li"),target=null;for(var i=0;i<els.length;i++){var t=(els[i].textContent||"").trim();if(t==="\u5237\u65b0\u7f13\u5b58"){target=els[i];break;}}if(!target)for(var i=0;i<els.length;i++){var t=(els[i].textContent||"").trim();if(t.indexOf("\u5237\u65b0\u7f13\u5b58")>=0&&t.length<=8){target=els[i];break;}}if(!target||!target.parentNode)return;var b=target.cloneNode(false);b.id=ID;b.removeAttribute("disabled");b.style.cursor="pointer";if(b.tagName==="A")b.href="/webdav-import/";else b.type="button";b.textContent="WebDAV \u5bfc\u5165";b.addEventListener("click",function(e){e.preventDefault();location.href="/webdav-import/";});target.parentNode.insertBefore(b,target.nextSibling);}ensure();new MutationObserver(ensure).observe(document.documentElement,{childList:true,subtree:true});setInterval(ensure,1000);})();</script>'; at=text.lower().rfind("</body>"); text=text[:at]+button+text[at:] if at>=0 else text+button; return text.encode()

def create_app(config=None):
    config=config or AppConfig()
    if config.require_auth and (not config.auth_username or not config.auth_password):raise ValueError("READER_AUTH_USERNAME and READER_AUTH_PASSWORD are required")
    store=Store(config);importer=Importer(store);_seed_source(store,config)
    class Handler(http.server.BaseHTTPRequestHandler):
        server_version="ReaderWebDAV/2.0"
        def _authorized(self):
            if not config.require_auth:return True
            try:user,password=base64.b64decode(self.headers.get("Authorization","")[6:],validate=True).decode().split(":",1)
            except Exception:return False
            return hmac.compare_digest(user,config.auth_username) and hmac.compare_digest(password,config.auth_password)
        def _require_auth(self):
            if self._authorized():return True
            self.send_response(401);self.send_header("WWW-Authenticate",'Basic realm="Reader WebDAV"');self.send_header("Content-Length","0");self.end_headers();return False
        def _json(self,status,value):
            body=json.dumps(value,ensure_ascii=False).encode();self.send_response(status);self.send_header("Content-Type","application/json; charset=utf-8");self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
        def _body(self):return json.loads(self.rfile.read(int(self.headers.get("Content-Length","0")) or 0) or b"{}")
        def do_GET(self):
            path=urllib.parse.urlparse(self.path).path
            if path.rstrip("/")=="/webdav-import":
                if not self._require_auth():return
                body=(Path(__file__).parent.parent/"static"/"index.html").read_bytes();self.send_response(200);self.send_header("Content-Type","text/html; charset=utf-8");self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body);return
            if path.startswith("/webdav-import/api/"):
                if not self._require_auth():return
                return self._api_get(path.removeprefix("/webdav-import"))
            return self._proxy()
        def _api_get(self,path):
            if path=="/api/sources":return self._json(200,[dict(x) for x in store.db.execute("SELECT id,name,url,username,root,enabled,readonly,scan_interval,move_after_import,created_at FROM sources ORDER BY name")])
            if path=="/api/books":return self._json(200,[dict(x) for x in store.db.execute("SELECT * FROM books ORDER BY updated_at DESC")])
            if path=="/api/jobs":return self._json(200,[dict(x) for x in store.db.execute("SELECT * FROM jobs ORDER BY created_at DESC LIMIT 100")])
            if path.startswith("/api/jobs/"):
                row=store.db.execute("SELECT * FROM jobs WHERE id=?",(path.rsplit("/",1)[-1],)).fetchone();return self._json(200 if row else 404,dict(row) if row else {"error":"not found"})
            if path.startswith("/api/sources/") and path.endswith("/browse"):
                source_id=path.strip("/").split("/")[2];source=store.db.execute("SELECT * FROM sources WHERE id=?",(source_id,)).fetchone()
                if not source:return self._json(404,{"error":"source not found"})
                query=urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query);root=_normalize_remote_path(source["root"]);raw_folder=query.get("path",[""])[0]
                try: folder=_normalize_remote_path(raw_folder) or root
                except ValueError: return self._json(400,{"error":"\u8def\u5f84\u8d8a\u754c"})
                if root and folder!=root and not folder.startswith(root+"/"):return self._json(400,{"error":"\u8def\u5f84\u8d85\u51fa\u6765\u6e90\u6839\u76ee\u5f55"})
                dav=WebDAV(source["url"],source["username"] or "",_decrypt(source["password"],config.encryption_key),allow_private=config.allow_private_webdav);entries=dav.browse(folder);q=query.get("q",[""])[0].lower();entries=[x for x in entries if not q or q in x["name"].lower()];field=query.get("sort",["name"])[0];reverse=query.get("direction",["asc"])[0].lower()=="desc";entries=_sort_entries(entries,field,"desc" if reverse else "asc");return self._json(200,{"path":folder,"entries":entries})
            return self._json(404,{"error":"not found"})
        def do_POST(self):return self._write_api("POST") if urllib.parse.urlparse(self.path).path.startswith("/webdav-import/api/") else self._proxy()
        def do_PUT(self):return self._write_api("PUT") if urllib.parse.urlparse(self.path).path.startswith("/webdav-import/api/") else self._proxy()
        def do_DELETE(self):return self._write_api("DELETE") if urllib.parse.urlparse(self.path).path.startswith("/webdav-import/api/") else self._proxy()
        def _write_api(self,method):
            if not self._require_auth():return
            path=urllib.parse.urlparse(self.path).path.removeprefix("/webdav-import");parts=path.strip("/").split("/")
            try:
                payload=self._body() if method!="DELETE" else {}
                if method=="POST" and path=="/api/sources":
                    source_id=str(uuid.uuid4());store.execute("INSERT INTO sources VALUES(?,?,?,?,?,?,?,?,?,?,?)",(source_id,payload["name"],_validate_url(payload["url"],config.allow_private_webdav),payload.get("username",""),_crypt(payload.get("password",""),config.encryption_key),payload.get("root",""),1,int(bool(payload.get("readonly",False))),_parse_interval(payload.get("scan_interval",0)),time.time(),int(bool(payload.get("move_after_import",False)))));return self._json(201,{"id":source_id})
                if method=="PUT" and len(parts)==3 and parts[:2]==["api","sources"]:
                    old=store.db.execute("SELECT * FROM sources WHERE id=?",(parts[2],)).fetchone();
                    if not old:return self._json(404,{"error":"source not found"})
                    password=_crypt(payload["password"],config.encryption_key) if payload.get("password") else old["password"];store.execute("UPDATE sources SET name=?,url=?,username=?,password=?,root=?,readonly=?,scan_interval=?,move_after_import=? WHERE id=?",(payload.get("name",old["name"]),_validate_url(payload.get("url",old["url"]),config.allow_private_webdav),payload.get("username",old["username"]),password,payload.get("root",old["root"]),int(payload.get("readonly",old["readonly"])),_parse_interval(payload.get("scan_interval",old["scan_interval"])),int(payload.get("move_after_import",old["move_after_import"])),parts[2]));return self._json(200,{"ok":True})
                if method=="DELETE" and len(parts)==3 and parts[:2]==["api","sources"]:store.execute("DELETE FROM sources WHERE id=?",(parts[2],));return self._json(200,{"ok":True})
                if method=="POST" and len(parts)==4 and parts[:2]==["api","sources"] and parts[3]=="test":
                    source=store.db.execute("SELECT * FROM sources WHERE id=?",(parts[2],)).fetchone();dav=WebDAV(source["url"],source["username"] or "",_decrypt(source["password"],config.encryption_key),allow_private=config.allow_private_webdav);return self._json(200,{"ok":True,"entries":dav.list(source["root"])})
                if method=="POST" and len(parts)==4 and parts[:2]==["api","sources"] and parts[3]=="import":return self._json(202,{"job_id":importer.start(parts[2],payload.get("paths"),bool(payload.get("replace")))})
                if method=="POST" and path=="/api/scan":return self._json(202,{"jobs":[importer.start(x["id"]) for x in store.db.execute("SELECT id FROM sources WHERE enabled=1")]})
                if method=="POST" and path=="/api/backup":
                    importer.backup(payload["source_id"],payload.get("path",config.backup_path));return self._json(200,{"ok":True})
                return self._json(404,{"error":"not found"})
            except Exception as error:return self._json(400,{"error":_user_error(error)})
        def _proxy(self):
            parsed=urllib.parse.urlsplit(config.backend_url)
            if self.headers.get("Upgrade"):
                return self._proxy_upgrade(parsed)
            conn=(http.client.HTTPSConnection if parsed.scheme=="https" else http.client.HTTPConnection)(parsed.hostname,parsed.port or (443 if parsed.scheme=="https" else 80),timeout=60);headers=_forward_headers(self.headers);headers["Host"]=parsed.netloc;headers["Accept-Encoding"]="gzip, identity"
            try:
                transfer=self.headers.get("Transfer-Encoding","").lower().strip(); length=int(self.headers.get("Content-Length","0"))
                if transfer=="chunked":
                    spool,size=_spool_chunked(self.rfile); headers.pop("Transfer-Encoding",None); headers["Content-Length"]=str(size)
                    try:
                        conn.putrequest(self.command,self.path); [conn.putheader(k,v) for k,v in headers.items()]; conn.endheaders()
                        with open(spool,"rb") as body_stream:
                            while chunk:=body_stream.read(1024*1024): conn.send(chunk)
                    finally: os.unlink(spool)
                elif length:
                    conn.putrequest(self.command,self.path); [conn.putheader(k,v) for k,v in headers.items()]; conn.endheaders()
                    remaining=length
                    while remaining:
                        chunk=self.rfile.read(min(1024*1024,remaining))
                        if not chunk:break
                        conn.send(chunk); remaining-=len(chunk)
                else: conn.request(self.command,self.path,body=None,headers=headers)
                response=conn.getresponse();ctype=response.getheader("Content-Type","");encoding=response.getheader("Content-Encoding","").lower()
                if "text/html" in ctype.lower() and encoding in {"","identity","gzip"} and (response.length is None or response.length<=8*1024*1024):
                    raw=response.read();encoding=response.getheader("Content-Encoding","").lower();was_gzip=encoding=="gzip"
                    if was_gzip:raw=gzip.decompress(raw)
                    data=_inject_html(raw,ctype)
                    if was_gzip:data=gzip.compress(data)
                    self.send_response(response.status,response.reason)
                    for k,v in response.getheaders():
                        if k.lower() not in HOP_HEADERS and k.lower()!="content-length":
                            if k.lower()=="location":v=v.replace(f"{parsed.scheme}://{parsed.netloc}",f"{self.headers.get('X-Forwarded-Proto','http')}://{self.headers.get('Host','')}").replace(f"http://127.0.0.1:{parsed.port}",f"http://{self.headers.get('Host','')}")
                            self.send_header(k,v)
                    self.send_header("Content-Length",str(len(data)));self.end_headers();self.wfile.write(data)
                else:
                    self.send_response(response.status,response.reason)
                    for k,v in response.getheaders():
                        if k.lower() not in HOP_HEADERS:self.send_header(k,v)
                    self.end_headers()
                    while chunk:=response.read(65536):self.wfile.write(chunk)
            except Exception as error:self.send_error(502,f"Reader backend unavailable: {error}")
            finally:conn.close()
        def _proxy_upgrade(self,parsed):
            port=parsed.port or (443 if parsed.scheme=="https" else 80)
            if parsed.scheme=="https":return self.send_error(501,"HTTPS WebSocket backend is not supported")
            backend=socket.create_connection((parsed.hostname,port),timeout=30)
            try:
                lines=[f"{self.command} {self.path} HTTP/1.1\r\n"]
                for key,value in _forward_headers(self.headers,preserve_upgrade=True).items():
                    lines.append(f"{key}: {value}\r\n")
                lines.append(f"Host: {parsed.netloc}\r\n\r\n");backend.sendall("".join(lines).encode("latin-1"))
                response=bytearray()
                while b"\r\n\r\n" not in response:
                    chunk=backend.recv(4096)
                    if not chunk:raise ConnectionError("Reader closed WebSocket handshake")
                    response.extend(chunk)
                self.connection.sendall(response)
                sockets=[self.connection,backend]
                while True:
                    readable,_,_=select.select(sockets,[],[],60)
                    if not readable:continue
                    for source in readable:
                        data=source.recv(65536)
                        if not data:return
                        (backend if source is self.connection else self.connection).sendall(data)
            except (OSError,ConnectionError):return
            finally:backend.close()
        def log_message(self,*_):pass
    return Handler,store,importer
def _seed_source(store,config):
    name,url=os.getenv("WEBDAV_SOURCE_NAME"),os.getenv("WEBDAV_SOURCE_URL")
    if not name or not url or store.db.execute("SELECT 1 FROM sources LIMIT 1").fetchone():return
    store.execute("INSERT INTO sources VALUES(?,?,?,?,?,?,?,?,?,?,?)",(str(uuid.uuid4()),name,_validate_url(url,config.allow_private_webdav),os.getenv("WEBDAV_SOURCE_USERNAME",""),_crypt(os.getenv("WEBDAV_SOURCE_PASSWORD",""),config.encryption_key),os.getenv("WEBDAV_SOURCE_ROOT",""),1,int(os.getenv("WEBDAV_SOURCE_READONLY","0")=="1"),0,time.time(),int(os.getenv("WEBDAV_SOURCE_MOVE_AFTER_IMPORT","0")=="1")))
def serve(host="0.0.0.0",port=8080,config=None):handler,_,_=create_app(config);App((host,port),handler).serve_forever()
if __name__=="__main__":serve()



