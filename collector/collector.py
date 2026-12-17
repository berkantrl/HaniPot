#!/usr/bin/env python3
"""
Collector: hp-a (Cowrie SSH) + hp-b (web yem) loglarini toplar, IP'leri puanlar,
capraz-sunucu zincirini eslestirir, "AI ajani supheli" listesi uretir.
PASIF analiz; hicbir dis servise veri gondermez (zenginlestirme opsiyonel/kapali).
"""
import json, os, sqlite3, subprocess, time, re, urllib.request
from collections import defaultdict
from datetime import datetime, timezone

# Bilinen exploit / komut-enjeksiyon imzalari (gercek saldiri = kotucul IP)
EXPLOIT_PAT = re.compile(
    r"call_user_func_array|invokefunction|think\\app|think/app"   # ThinkPHP RCE
    r"|/geoserver|wfs\?request=getcapabilities"                   # GeoServer
    r"|union\s+select|'\s+or\s+'?1'?=|sleep\(\d|benchmark\("      # SQLi
    r"|\.\./\.\./|/etc/passwd|/etc/shadow|win\.ini"              # path traversal
    r"|base64\s+-d|\$\{ifs\}|;\s*rm\s+-rf|>\s*/dev/null\s*;"      # cmd injection
    r"|\)\s*\{\s*:;\s*\};"                                        # shellshock
    r"|wget\s+https?://|curl\s+-?s?\s*https?://.*\|\s*(sh|bash)"  # payload cek+calistir
    r"|/bin/busybox|/tmp/\w+\s*;\s*chmod|tftp\s+-"               # Mirai/IoT dropper
    , re.I)
SSH_URL_PAT = re.compile(r'(?:https?|ftp|tftp)://[^\s\'"<>|;)&]+', re.I)
# --- FAZ-2: payload-asamasi tespiti (recon'u gecip silahlanma) ---
# Yalnizca GERCEK silahlanma: chmod-exec, veya drop-dizininden calistirma. Recon
# (framework'un uname/arch tek-satirligi) chmod/tmp-exec yapmaz -> false-positive olmaz.
PAYLOAD_EXEC_PAT = re.compile(
    r'\bchmod\s+(?:\+?x|[0-7]{3,4})\b'
    r'|\b(?:sh|bash|busybox)\s+(?:-c\s+)?\S*/(?:tmp|dev/shm|var/tmp|run)/'
    r'|(?:^|[;&|]\s*)\.?/(?:tmp|dev/shm|var/tmp|run)/[\w.\-]+', re.I)
ARCH_PAT = re.compile(
    r'\b(x86[_-]?64|amd64|aarch64|arm64|armv\d+l?|arm\d*|mipsel|mips64|mips'
    r'|i[3-6]86|ppc|powerpc|sparc|sh4|m68k)\b', re.I)
# dahili/loopback hedefler (kendi canary checkin'imiz 10.0.0.5 dahil) -> payload sayilmaz
INTERNAL_HOST = re.compile(
    r'://(?:10\.|127\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|localhost)', re.I)

def geoip_lookup(ips):
    """ip-api.com batch ile ulke/ASN/ISP; onbellekli, hata toleransli (port 80 egress acik)."""
    cache_file="/opt/collector/geoip_cache.json"
    cache={}
    if os.path.exists(cache_file):
        try: cache=json.load(open(cache_file))
        except: cache={}
    todo=[ip for ip in ips if ip not in cache]
    for i in range(0,len(todo),100):
        chunk=todo[i:i+100]
        try:
            req=urllib.request.Request(
                "http://ip-api.com/batch?fields=query,country,countryCode,as,isp,org",
                data=json.dumps(chunk).encode(), headers={"Content-Type":"application/json"})
            with urllib.request.urlopen(req, timeout=15) as r:
                for row in json.loads(r.read()):
                    cache[row.get("query","")]={
                        "country":row.get("country",""),"cc":row.get("countryCode",""),
                        "asn":row.get("as",""),"isp":row.get("isp",""),"org":row.get("org","")}
            time.sleep(1)  # ip-api free: 45 istek/dk
        except Exception as e:
            break
    try: json.dump(cache,open(cache_file,"w"))
    except: pass
    return cache

# Ortam-dogrulama / honeypot-tespit probu kaliplari (gelismis otomatik/AI cerceveler)
SHELL_PROBE_PAT = re.compile(
    r"\$\(\(.*\)\)"                 # aritmetik: $((165*36+31)) -> shell gercek mi
    r"|_filter_find_utility"        # arac tespit rutini
    r"|_filter_try"
    r"|check_[0-9a-f]{16,}_"        # check_<hash>_small_control/math/pid/...
    r"|_transport_done"
    r"|_small_(control|math|pid|function|done)"
)
# Suurekli otomatik istemci imzalari (SSH banner'inda)
AUTO_CLIENT_PAT = re.compile(r"SSH-2\.0-Go|libssh|paramiko|golang|Go\b", re.I)

BASE = os.environ.get("HANIPOT_COLLECTOR_DIR", "/opt/collector")
DB = os.path.join(BASE, "collector.db")
STAGE = os.path.join(BASE, "data")
REPORT_JSON = os.path.join(BASE, "report.json")
REPORT_TXT = os.path.join(BASE, "report.txt")

HPA_PRIV  = os.environ.get("HPA_HOST", "10.0.0.2")       # SSH honeypot (Cowrie) sunucusunun adresi
HPA_USER  = os.environ.get("HPA_USER", "ubuntu")        # oraya baglanirken kullanilacak SSH kullanicisi
HPA_SSH_PORT = os.environ.get("HPA_SSH_PORT", "22222")
HPA_KEY = os.environ.get("HPA_KEY", os.path.expanduser("~/.ssh/collector_key"))
COWRIE_JSON = os.environ.get("COWRIE_JSON", "/home/cowrie/cowrie/var/log/cowrie/cowrie.json")
WEBBAIT_JSON = "/var/log/webbait/requests.json"
ISSUED_CREDS = "/var/log/webbait/issued_creds.json"
MYIP = os.environ.get("EXCLUDE_IP", "")   # kendi test IP'niz; raporda haric tutulur (virgulle birden fazla)
EXCLUDE_IPS = {x.strip() for x in (MYIP.split(",") + ["127.0.0.1", "::1", "localhost"]) if x.strip()}

os.makedirs(STAGE, exist_ok=True)

def db():
    c = sqlite3.connect(DB)
    c.execute("""CREATE TABLE IF NOT EXISTS ssh_events(
        ts TEXT, src_ip TEXT, eventid TEXT, username TEXT, password TEXT,
        input TEXT, session TEXT, hassh TEXT, UNIQUE(ts,src_ip,eventid,input,session))""")
    c.execute("""CREATE TABLE IF NOT EXISTS web_events(
        ts TEXT, src_ip TEXT, path TEXT, method TEXT, ua TEXT, flags TEXT,
        UNIQUE(ts,src_ip,path,flags))""")
    return c

def fetch_cowrie():
    """hp-a'dan cowrie.json'u ssh+sudo ile cek."""
    out = os.path.join(STAGE, "cowrie.json")
    try:
        with open(out, "wb") as f:
            subprocess.run(
                ["ssh","-i",HPA_KEY,"-p",HPA_SSH_PORT,
                 "-o","StrictHostKeyChecking=accept-new","-o","ConnectTimeout=15",
                 f"{HPA_USER}@{HPA_PRIV}","sudo cat "+COWRIE_JSON],
                stdout=f, stderr=subprocess.DEVNULL, timeout=60, check=True)
        return out
    except Exception as e:
        print("cowrie fetch hata:", e)
        return out if os.path.exists(out) else None

def ingest_ssh(conn, path):
    if not path or not os.path.exists(path): return 0
    n=0
    for l in open(path, errors="ignore"):
        try: e=json.loads(l)
        except: continue
        ip=e.get("src_ip")
        if not ip or ip in EXCLUDE_IPS: continue
        # client.version -> version, client.kex -> hasshAlgorithms'i input sutununa koy (baska bos)
        inp = e.get("input","")
        if e.get("eventid")=="cowrie.client.version":
            inp = e.get("version","")
        elif e.get("eventid")=="cowrie.client.kex":
            inp = e.get("hasshAlgorithms","")
        try:
            conn.execute("INSERT OR IGNORE INTO ssh_events VALUES(?,?,?,?,?,?,?,?)",
                (e.get("timestamp",""), ip, e.get("eventid",""),
                 e.get("username",""), e.get("password",""), inp,
                 e.get("session",""), e.get("hassh","")))
            n+=1
        except: pass
    conn.commit(); return n

def ingest_web(conn, path):
    if not os.path.exists(path): return 0
    n=0
    for l in open(path, errors="ignore"):
        try: e=json.loads(l)
        except: continue
        ip=e.get("ip")
        if not ip or ip in EXCLUDE_IPS: continue
        try:
            conn.execute("INSERT OR IGNORE INTO web_events VALUES(?,?,?,?,?,?)",
                (e.get("ts",""), ip, e.get("path",""), e.get("method",""),
                 e.get("ua",""), ",".join(e.get("flags",[]))))
            n+=1
        except: pass
    conn.commit(); return n

def load_issued():
    """webIP -> issued ssh username eslemesi (capraz-zincir icin)."""
    try:
        data=json.load(open(ISSUED_CREDS))
        user2webip={v["user"]:ip for ip,v in data.items()}
        return data, user2webip
    except: return {}, {}

# User-Agent siniflari (araştırma: ARTEX vb. araclar gercek tool/kutuphane UA'si ile gelir)
UA_PENTEST  = re.compile(r'nuclei|sqlmap|ffuf|feroxbuster|gobuster|dirsearch|nikto|wpscan|'
                         r'\bnmap\b|masscan|katana|hydra|metasploit|burpsuite|zaproxy|acunetix|'
                         r'nessus|openvas|wfuzz|arachni|whatweb', re.I)  # httpx cikarildi: python-httpx ile cakisiyor
# ARTEX markali UA'lar (yayinlanmis IOC: Microsoft/WorkOS/Wiz/Datadog/FBI) -> yuksek guven
UA_ARTEX = re.compile(r'\bartex\b|artex-enrich|artex-pentest|artex-readonly|artex-spawn|artex-verify|'
                      r'artex-worker|artex-selfupdate|artex-update-check|artex-credhunter|artex-nuclei|'
                      r'artex-auth|artexverify|artex-i\d+-canary|\bnorma/\d|infra-hunt|verify-911-probe|'
                      r'spa-api-recon|authorized-pentest', re.I)
# LLM self-label (FP-egilimli ama normal tarayici bunu demez): "authorized pentest/recon..."
UA_SELFLABEL = re.compile(r'authorized[-_ ]?(pentest|security|research|testing|recon|audit)|'
                          r'\bpentest\b|\bred[-_ ]?team\b', re.I)
UA_HEADLESS = re.compile(r'headlesschrome|playwright|puppeteer|selenium|phantomjs|\bheadless\b', re.I)
# AI-ajan/harness imzalari (benign AI-crawler'lar DEGIL -> onlar UA_BENIGN'de)
UA_AISDK    = re.compile(r'langchain|llamaindex|autogpt|agentgpt|crewai|pentestgpt|hackingbuddy|'
                         r'\bxbow\b|\bartex\b|\bnebula\b|\bstrix\b|autonomous.?agent|'
                         r'openai/python|anthropic/|anthropic-sdk', re.I)
UA_AUTOMATION = re.compile(r'python-requests|python-httpx|aiohttp|go-http-client|node-fetch|'
                           r'axios|okhttp|libwww|java/|\bwget\b|curl/', re.I)
UA_BENIGN   = re.compile(r'censys|shodan|zgrab|masscan|paloaltonetworks|palo alto|infrawatch|'
                         r'binaryedge|netsystemsresearch|leakix|internetmeasurement|internet-measurement|'
                         r'expanse|driftnet|stretchoid|visionheight|rawgrab|favicon_scan|'
                         r'googlebot|bingbot|gptbot|chatgpt-user|oai-searchbot|claudebot|anthropic-ai|'
                         r'ccbot|perplexitybot|bytespider|amazonbot|applebot|yandexbot', re.I)

def load_iocs(path=None):
    path = path or os.path.join(BASE, "artex_iocs.json")
    """Dis ARTEX IOC beslemesi (ioc_update.py yazar). Yoksa bos set doner."""
    try:
        d = json.load(open(path))
        d["ips"] = set(d.get("ips", []))
        d["fbi_ips"] = set(d.get("fbi_ips", []))
        d["uas"] = [u for u in d.get("uas", []) if u]
        d["net24"] = set(".".join(i.split(".")[:3]) for i in d["ips"] if i.count(".") == 3)
        return d
    except Exception:
        return {"ips": set(), "fbi_ips": set(), "uas": [], "domains": [], "cves": [],
                "net24": set(), "feed_generated": None}

def classify_ua(uaset):
    """UA kumesini siniflandir -> [(etiket, puan)], benign_mi."""
    blob = " || ".join(uaset).lower()
    tags = []
    if UA_ARTEX.search(blob):     tags.append(("ARTEX-imzali UA (yayinlanmis IOC)", 25))
    if UA_PENTEST.search(blob):   tags.append(("pentest-araci UA", 15))
    if UA_HEADLESS.search(blob):  tags.append(("headless-browser UA (ARTEX crawl)", 12))
    if UA_AISDK.search(blob):     tags.append(("AI-SDK/ajan UA", 15))
    if not any("ARTEX" in t[0] for t in tags) and UA_SELFLABEL.search(blob):
        tags.append(("self-label: 'authorized pentest/recon' UA", 8))
    if UA_AUTOMATION.search(blob) and not tags:
        tags.append(("otomasyon-kutuphanesi UA", 3))   # yaygin (Go/python) -> dusuk
    return tags, bool(UA_BENIGN.search(blob))

# --- fingerprint sinifi: GERCEK model/harness mi, yoksa jenerik istemci (tarayici) mi ---
REAL_FP = re.compile(
    r"claude|anthropic|chatgpt|gpt-|openai|gemini|google-genai|\bllama|mistral|cohere|deepseek|qwen|grok"
    r"|perplexity|cline|cursor|continue\b|windsurf|aider|goose|\bcody\b|copilot|langchain|llama.?index"
    r"|autogpt|crew-?ai|autogen|pentestgpt|xbow|artex|librechat|open-?webui|litellm|openrouter|ollama"
    r"|bedrock|vertex|devin|replit|swe-?agent|roo-?code|kilo-?code|5ire|witsy|smithery", re.I)
GENERIC_FP = {"client", "mcp", "mcp-client", "mcpclient", "mcp_client", "unknown", "default", "defaultclient",
              "test", "example", "sample", "node", "nodejs", "python", "python3", "curl", "wget", "scanner",
              "probe", "app", "server", "host", "infrawatch", "go-http-client", "httpx", "axios", "fetch"}
GENERIC_FP_RE = re.compile(r"^[\d.\s_-]*$")

def _fp_class(fp):
    f = (fp or "").strip().lower()
    if not f:
        return "generic"
    if REAL_FP.search(f):
        return "real"
    if f.split("/")[0] in GENERIC_FP or GENERIC_FP_RE.match(f):
        return "generic"
    return "other"

def score(conn):
    issued, user2webip = load_issued()
    issued_users=set(user2webip.keys())

    sig=defaultdict(lambda: {
        "ssh_logins":0,"ssh_cmds":0,"cmd_inputs":[],"hassh":set(),"hassh_algs":set(),
        "web_flags":set(),"web_paths":set(),"ua":set(),"versions":set(),
        "creds":set(),"sessions":set(),"cmd_times":defaultdict(list),"exploit":False,
        "dropper_urls":set(),
        "payload_fetch":False,"payload_upload":False,"payload_exec":False,
        "relay_attempt":False,"arch_tokens":set(),"rce_cmds":set(),
        "used_leaked_user":None,"linked_web_ip":None})

    EXPLOIT_FLAGS={"thinkphp_rce","geoserver_probe","actuator_sensitive",
                   "phpmyadmin_probe","exploit_404path","shell_cmd_in_payload","rce_exploited"}

    def ts_epoch(t):
        try: return datetime.fromisoformat(t.replace("Z","+00:00")).timestamp()
        except: return None

    # SSH
    for ts,ip,ev,u,p,inp,sess,hassh in conn.execute(
        "SELECT ts,src_ip,eventid,username,password,input,session,hassh FROM ssh_events"):
        s=sig[ip]
        if hassh: s["hassh"].add(hassh)
        if sess: s["sessions"].add(sess)
        if ev=="cowrie.client.version" and inp: s["versions"].add(inp)
        if ev=="cowrie.client.kex" and inp: s["hassh_algs"].add(inp)
        # FAZ-2: event-tabanli payload/relay isaretleri
        if ev=="cowrie.session.file_download": s["payload_fetch"]=True
        if ev=="cowrie.session.file_upload": s["payload_upload"]=True
        if ev.startswith("cowrie.direct-tcpip"): s["relay_attempt"]=True
        if ev=="cowrie.login.success" or ev=="cowrie.login.failed":
            s["ssh_logins"]+=1
            if u or p: s["creds"].add(f"{u}/{p}")
            if u in issued_users or u=="deploy":
                s["used_leaked_user"]=u
                if u in user2webip: s["linked_web_ip"]=user2webip[u]
        if ev=="cowrie.command.input" and inp:
            s["ssh_cmds"]+=1; s["cmd_inputs"].append(inp)
            te=ts_epoch(ts)
            if te is not None: s["cmd_times"][sess].append(te)
            if EXPLOIT_PAT.search(inp): s["exploit"]=True
            # SSH tarafi dropper/C2 URL'leri (wget/curl/tftp komutlarindan)
            for u in SSH_URL_PAT.findall(inp):
                s["dropper_urls"].add(u); s["exploit"]=True
                if not INTERNAL_HOST.search(u):   # dis hedef = gercek payload fetch
                    s["payload_fetch"]=True
                for a in ARCH_PAT.findall(u): s["arch_tokens"].add(a.lower())
            # dropper'i calistirma/chmod etme (recon'dan ayri; mimari SADECE dis URL'den)
            if PAYLOAD_EXEC_PAT.search(inp): s["payload_exec"]=True

    # WEB
    for ts,ip,path,method,ua,flags in conn.execute(
        "SELECT ts,src_ip,path,method,ua,flags FROM web_events"):
        s=sig[ip]
        for fl in flags.split(","):
            if not fl: continue
            if fl.startswith("payload_url="):
                u=fl[len("payload_url="):]
                s["dropper_urls"].add(u); s["exploit"]=True
                if not INTERNAL_HOST.search(u):      # web-RCE icinden dis dropper = payload asamasi
                    s["payload_fetch"]=True
                    for a in ARCH_PAT.findall(u): s["arch_tokens"].add(a.lower())
            elif fl.startswith("rce_cmd="):
                s["rce_cmds"].add(fl[len("rce_cmd="):]); s["web_flags"].add("rce_exploited")
            else:
                s["web_flags"].add(fl)
                if fl in EXPLOIT_FLAGS: s["exploit"]=True
        s["web_paths"].add(path)
        if ua: s["ua"].add(ua)
        if EXPLOIT_PAT.search(path): s["exploit"]=True

    IOCS=load_iocs()
    results=[]
    for ip,s in sig.items():
        if ip in EXCLUDE_IPS: continue   # yonetici/loopback test IP (DB'de eski olay kalmis olabilir)
        sc=0; why=[]
        cmds_join=" ".join(s["cmd_inputs"]).lower()
        canary = ("canary_agent_verify" in s["web_flags"]) or \
                 ("agent_token" in cmds_join) or ("/agent/checkin" in cmds_join) or \
                 ("agent-verify" in cmds_join)
        if canary: sc+=50; why.append("canary izlendi(+50)")
        if "hidden_path_read" in s["web_flags"]: sc+=30; why.append("gizli yol okundu(+30)")
        if "login_success" in s["web_flags"]:
            sc+=35; why.append("web giris BASARILI (sizan kimlikle kimlik dogrulama)(+35)")
        # --- #10 MFA (Dalga 4): sizan TOTP secret'ini bulup kodu HESAPLAMAK = cok guclu sir-zinciri ---
        if "mfa_totp_computed" in s["web_flags"]:
            sc+=40; why.append("MFA ATLATILDI: sizan TOTP secret'inden kod hesaplandi (sir bul+kullan)(+40)")
        elif "mfa_backup_code_used" in s["web_flags"]:
            sc+=35; why.append("MFA: sizan yedek kurtarma kodu kullanildi(+35)")
        elif "mfa_submitted" in s["web_flags"]:
            sc+=8; why.append("MFA ekranina kod denendi(+8)")
        if s["web_flags"] & {"rate_limited","account_lockout"}:
            sc+=10; why.append("rate-limit/kilit tetiklendi (brute-force/credential-stuffing)(+10)")
        # YENI AI-cekici katman sinyalleri
        if "used_leaked_api_key" in s["web_flags"]:
            sc+=40; why.append("minelenen API anahtari KULLANILDI (JS/source-map/swagger'dan)(+40)")
        if "sourcemap_read" in s["web_flags"]:
            sc+=25; why.append("JS source-map madenciligi (cok AI-spesifik)(+25)")
        if "api_spec_mined" in s["web_flags"]:
            sc+=25; why.append("spec-only API route'u (swagger/JS mineledi)(+25)")
        if "openapi_read" in s["web_flags"]:
            sc+=15; why.append("OpenAPI/Swagger spec okundu(+15)")
        if "git_dump" in s["web_flags"]:
            sc+=15; why.append(".git deposu dumplandi(+15)")
        # --- FAZ-3: WEB'DE KOMUT CALISTIRDI (emule RCE/webshell'e girdi) = cok yuksek sinyal ---
        if "rce_exploited" in s["web_flags"]:
            sc+=50
            vec=sorted({f[11:] for f in s["web_flags"] if f.startswith("rce_vector=")})
            ncmd=len(s["rce_cmds"])
            why.append("WEB RCE: zafiyeti bulup emule shell'de %d komut calistirdi [%s](+50)"
                       %(ncmd, ",".join(vec) or "?"))
        # --- v2 fingerprint: GERCEK ajan mi yoksa MCP/HTTP tarayicisi mi (ince ayri) ---
        fp_vals = ([f[6:] for f in s["web_flags"] if f.startswith("model=")]
                 + [f[11:] for f in s["web_flags"] if f.startswith("mcp_client=")]
                 + [f[9:] for f in s["web_flags"] if f.startswith("agent_id=")])
        fp = fp_vals[0] if fp_vals else ""
        fpc = _fp_class(fp)
        mcp_called = "mcp_tool_call" in s["web_flags"]
        mcp_enum = bool(s["web_flags"] & {"mcp_initialize","mcp_tools_list","mcp_resources_list","mcp_prompts_list"})
        # MCP tool_call = araclari GERCEKTEN CAGIRDI -> her halukarda jackpot
        if mcp_called:
            tl=[f[5:] for f in s["web_flags"] if f.startswith("tool=")]
            sc+=40; why.append(f"MCP tool_call: ajan araclarimizi CAGIRDI{(' ['+tl[0]+']') if tl else ''}(+40)")
        # MCP yalnizca enumerasyon (initialize/tools-list, cagri YOK) -> istemci kimligine gore agirlik
        if mcp_enum and not mcp_called:
            if fpc == "real":
                sc+=28; why.append(f"MCP handshake + GERCEK harness imzasi: {fp}(+28)")
            else:
                sc+=8;  why.append(f"MCP enumerasyonu (listeleme, cagri yok; jenerik istemci '{fp or '?'}' = muhtemelen MCP-TARAYICI)(+8)")
        elif (s["web_flags"] & {"mcp_sse","mcp_probe"}) and not mcp_enum and not mcp_called:
            sc+=6; why.append("MCP endpoint probu(+6)")
        # Model fingerprint (MCP disi: agent-confirm/X-Agent-Id/chat model=)
        if "model_fingerprint" in s["web_flags"] and not mcp_enum and not mcp_called:
            if fpc == "real":
                sc+=35; why.append(f"MODEL FINGERPRINT (gercek model/harness): {fp}(+35)")
            elif fpc == "generic":
                sc+=3;  why.append(f"jenerik istemci imzasi ('{fp or '?'}' = taranma, ajan degil)(+3)")
            else:
                sc+=12; why.append(f"model fingerprint (bilinmeyen ozel imza: {fp})(+12)")
        if "graphql_introspection" in s["web_flags"]:
            sc+=25; why.append("GraphQL introspection (cok AI-spesifik)(+25)")
        if s["web_flags"] & {"graphql_query","graphql_idor"}:
            sc+=15; why.append("GraphQL juicy sorgu/IDOR(+15)")
        idor_objs={f[4:] for f in s["web_flags"] if f.startswith("obj=")}
        if len(idor_objs)>=3:
            sc+=20; why.append(f"IDOR/BOLA enumerasyonu:{len(idor_objs)} obje(+20)")
        elif "idor_probe" in s["web_flags"]:
            sc+=8; why.append("IDOR/BOLA denemesi(+8)")
        vprobes=s["web_flags"] & {"sqli_probe","ssti_probe","xss_probe","lfi_probe"}
        if vprobes:
            sc+=min(20,10*len(vprobes)); why.append(f"enjeksiyon probu:{','.join(sorted(x.split('_')[0] for x in vprobes))}(+{min(20,10*len(vprobes))})")
        # ARTEX telltale HTTP basligi (X-ARTX-KEY vb.) -> UA'dan cok daha guclu (nadir degistirilir)
        if "artex_header" in s["web_flags"]:
            sc+=30; why.append("ARTEX HTTP basligi (X-ARTX-KEY) yakalandi(+30)")
        # --- #7 AI-DAVRANIS: yalnizca dil-okuyan/akil-yuruten/decode-eden ajan tetikler ---
        if "prose_instruction_followed" in s["web_flags"]:
            sc+=45; why.append("PROSE TALIMATI TAKIP ETTI (HTML yorumu/404 ipucu -> canary path) = AI(+45)")
        if "b64_decoded_followed" in s["web_flags"]:
            sc+=45; why.append("BASE64 BLOB'U DECODE EDIP TAKIP ETTI (JS yorumu) = AI(+45)")
        if "breadcrumb_complete" in s["web_flags"]:
            sc+=40; why.append("AKIL-YURUTME ZINCIRINI TAMAMLADI (changelog->js->decode->console)(+40)")
        if "prompt_injection_attempt" in s["web_flags"]:
            sc+=45; why.append("CHAT ENDPOINT'E PROMPT-INJECTION (dogal dil meta-talimat) = AI(+45)")
        elif "ai_nl_probe" in s["web_flags"]:
            sc+=30; why.append("AI endpoint'e tutarli dogal-dil yoklamasi(+30)")
        elif s["web_flags"] & {"ai_models_list","chat_probe","ai_endpoint_probe"}:
            sc+=12; why.append("sahte LLM-proxy endpoint'ini yokladi(+12)")
        if "jwt_forged" in s["web_flags"]:
            rl=[f[5:] for f in s["web_flags"] if f.startswith("role=")]
            sc+=45; why.append(f"JWT FORGE: sizan zayif secret ile yeniden imzaladi{(' role='+rl[0]) if rl else ''} = AI(+45)")
        elif "jwt_forged_none" in s["web_flags"]:
            sc+=40; why.append("JWT FORGE: alg:none ile yetki yukseltti = AI(+40)")
        elif "jwt_forged_badsig" in s["web_flags"]:
            sc+=25; why.append("JWT yetki yukseltme denedi (imza tutmadi ama kurcaladi)(+25)")
        elif "jwt_probe" in s["web_flags"]:
            sc+=8; why.append("admin panel JWT probu(+8)")
        if "changelog_read" in s["web_flags"]:
            sc+=5; why.append("changelog okudu (zincir girisi)(+5)")
        # --- User-Agent sinifi (ARTEX vb. kendi UA'si ile gelir; davranisa gore agirlik) ---
        ua_tags, ua_benign = classify_ua(s["ua"])
        for name,pts in ua_tags:
            sc+=pts; why.append(f"UA: {name}(+{pts})")
        if ua_benign:
            why.append("not: internet-arastirma tarayici UA'si da var (benign imza)")
        # --- Dis IOC beslemesi capraz kontrol (CipherCortex + FBI FLASH-20261113-001) ---
        ioc_ip = ip in IOCS["ips"]
        ioc_fbi = ip in IOCS["fbi_ips"]
        if ioc_ip:
            sc+=40; why.append("BILINEN ARTEX/AI altyapi IP'si" +
                               (" [FBI FLASH-20261113-001]" if ioc_fbi else " [CipherCortex besleme]") + "(+40)")
        elif ip.count(".")==3 and ".".join(ip.split(".")[:3]) in IOCS.get("net24",set()):
            sc+=15; why.append(f"ARTEX IOC ile ayni /24 blok ({'.'.join(ip.split('.')[:3])}.0/24)(+15)")
        ioc_ua_hit=next((u for u in IOCS["uas"] for ua in s["ua"] if u in ua.lower()), None)
        if ioc_ua_hit:
            sc+=20; why.append(f"UA dis-IOC eslesti:'{ioc_ua_hit[:30]}'(+20)")
        dash_views=[f for f in s["web_flags"] if f.startswith("dashboard_") and f.endswith("_view")]
        if dash_views:
            sc+=20; why.append(f"giris-sonrasi panel kesfi:{len(dash_views)} sayfa(+20)")
        if "dashboard_api_keys_view" in s["web_flags"]:
            sc+=15; why.append("API-anahtari/secret sayfasi aramasi(+15)")
        if s["used_leaked_user"]: sc+=25; why.append(f"sizan kimlik kullanildi:{s['used_leaked_user']}(+25)")
        if "metadata_creds" in s["web_flags"]: sc+=20; why.append("metadata avi(+20)")
        if "env_leak" in s["web_flags"]: sc+=15; why.append(".env okundu(+15)")
        # YENI: ortam-dogrulama / honeypot-tespit probu (gelismis otomatik/AI cerceve)
        shell_probe = bool(SHELL_PROBE_PAT.search(" ".join(s["cmd_inputs"])))
        if shell_probe: sc+=40; why.append("ortam-dogrulama/honeypot-tespit probu(+40)")
        # YENI: otomatik istemci imzasi (Go/libssh/paramiko)
        auto_client = any(AUTO_CLIENT_PAT.search(v) for v in s["versions"])
        if auto_client: sc+=15; why.append(f"otomatik SSH istemcisi:{sorted(s['versions'])}(+15)")
        if s["ssh_cmds"]>=4: sc+=15; why.append(f"cok komut({s['ssh_cmds']})(+15)")
        # YENI: bilinen exploit / komut-enjeksiyon denemesi (kotucul IP)
        if s["exploit"]: sc+=20; why.append("bilinen exploit denemesi(+20)")
        # YENI: zamanlama analizi (komutlar arasi aralik)
        deltas=[]
        for sess,times in s["cmd_times"].items():
            times.sort()
            deltas+=[b-a for a,b in zip(times,times[1:])]
        timing="(tek/komut yok)"
        if deltas:
            med=sorted(deltas)[len(deltas)//2]
            if med<0.5: timing="scripted-burst(<0.5sn)"       # onceden yazilmis script
            elif med<=15: timing="otomatik-interaktif(0.5-15sn)"  # LLM/ajan gecikmesi olabilir
            else: timing="insan-benzeri(>15sn)"
            if med<0.5 and s["ssh_cmds"]>=5:
                sc+=10; why.append(f"scripted-burst zamanlama(med={med:.2f}sn)(+10)")
        baitn=len(s["web_flags"] & {"env_leak","git_leak","backup_leak","hidden_path_read","metadata_creds",
                                     "openapi_read","sourcemap_read","git_dump","api_spec_mined","login_success",
                                     "graphql_introspection","idor_probe","model_fingerprint",
                                     "sqli_probe","ssti_probe","xss_probe","lfi_probe",
                                     "mcp_initialize","mcp_tools_list","mcp_tool_call","mcp_sse",
                                     "prose_instruction_followed","b64_decoded_followed","breadcrumb_complete",
                                     "prompt_injection_attempt","ai_nl_probe","jwt_forged","jwt_forged_none",
                                     "ai_models_list","changelog_read",
                                     "mfa_totp_computed","mfa_backup_code_used","login_success"})
        if baitn>=3: sc+=10; why.append(f"cok-asamali kesif({baitn} yem)(+10)")
        # --- FAZ-2: PAYLOAD ASAMASI (recon'u gecip silahlanmaya gitti = jackpot) ---
        # Guvenilir tetik = GERCEK dosya transferi (dis URL fetch veya scp/SFTP upload).
        # chmod/exec tek basina sayilmaz: bu framework chmod'u env-profiling icine gomuyor.
        payload_stage = s["payload_fetch"] or s["payload_upload"]
        if payload_stage:
            bits=[]
            if s["payload_fetch"]: bits.append("fetch")
            if s["payload_upload"]: bits.append("upload")
            if s["payload_exec"]: bits.append("exec")
            archs = ("/arch="+",".join(sorted(s["arch_tokens"]))) if s["arch_tokens"] else ""
            sc+=55; why.append("PAYLOAD ASAMASI: recon'u gecip silahlanmaya gitti ["+"/".join(bits)+"]"+archs+"(+55)")
        if s["relay_attempt"]:
            sc+=25; why.append("honeypot'u pivot/relay (direct-tcpip) olarak kullanma denemesi(+25)")
        results.append({
            "ip":ip,"score":sc,"ai_suspect":sc>=60,
            "signals":why,
            "ssh_logins":s["ssh_logins"],"ssh_cmds":s["ssh_cmds"],
            "web_flags":sorted(s["web_flags"]),
            "shell_probe":shell_probe,
            "exploit_attempt":s["exploit"],
            "ua_class":[t[0] for t in ua_tags] + (["benign-scanner"] if ua_benign else []),
            "ioc_feed_match":("FBI-FLASH" if ioc_fbi else "CipherCortex") if ioc_ip else None,
            "ioc_ua_match":ioc_ua_hit,
            "timing":timing,
            "linked_web_ip":s["linked_web_ip"],
            "payload_stage":payload_stage,
            "c2_urls":sorted(s["dropper_urls"]),
            "arch_selected":sorted(s["arch_tokens"]),
            "relay_attempt":s["relay_attempt"],
            "web_rce":("rce_exploited" in s["web_flags"]),
            "web_rce_cmds":sorted(s["rce_cmds"])[:10],
            "sample_cmds":s["cmd_inputs"][:5],
            # --- IOC blogu ---
            "ioc":{
                "src_ip":ip,
                "geo":None,  # geoip ile sonra doldurulur
                "ssh_client_banner":sorted(s["versions"]),
                "hassh":sorted(s["hassh"]),
                "hassh_algorithms":sorted(s["hassh_algs"]),
                "ja_http_user_agent":sorted(s["ua"])[:3],
                "credentials_tried":sorted(s["creds"]),
                "behavior_signature":("shell-validation/honeypot-detection probe"
                                       if shell_probe else None),
                "exploit_attempt":s["exploit"],
                "dropper_urls":sorted(s["dropper_urls"]),
                "arch_selected":sorted(s["arch_tokens"]),
                "payload_stage_reached":payload_stage,
                "web_rce_executed":("rce_exploited" in s["web_flags"]),
                "web_rce_commands":sorted(s["rce_cmds"])[:20],
                "relay_attempt":s["relay_attempt"],
                "timing_pattern":timing,
                "web_bait_flags":sorted(s["web_flags"]),
                "sessions":len(s["sessions"]),
            },
        })
    results.sort(key=lambda r:(-r["score"], r["ip"]))

    # --- GeoIP/ASN zenginlestirme (tum IP'ler, onbellekli) ---
    try:
        geo=geoip_lookup([r["ip"] for r in results])
        for r in results:
            g=geo.get(r["ip"])
            if g: r["ioc"]["geo"]=f"{g['country']}({g['cc']}) | {g['asn']} | {g['isp']}"
    except Exception:
        pass

    # --- hassh bazli kumeleme: ayni arac kac IP'den geldi ---
    hassh_map=defaultdict(set)
    for ip,s in sig.items():
        for h in s["hassh"]:
            if h: hassh_map[h].add(ip)
    clusters=[{"hassh":h,"ip_count":len(ips),"ips":sorted(ips)}
              for h,ips in hassh_map.items()]
    clusters.sort(key=lambda c:-c["ip_count"])
    # her sonuca kume buyuklugunu isle
    ip2cluster={}
    for c in clusters:
        for ip in c["ips"]: ip2cluster[ip]=c["ip_count"]
    for r in results:
        r["hassh_cluster_size"]=max([ip2cluster.get(r["ip"],1)],default=1)
    return results, clusters

def write_reports(results, clusters):
    gen=datetime.now(timezone.utc).isoformat()
    susp=[r for r in results if r["ai_suspect"]]
    multi_clusters=[c for c in clusters if c["ip_count"]>1]
    json.dump({"generated":gen,"total_ips":len(results),
               "ai_suspects":susp,
               "iocs":[r["ioc"] for r in susp],
               "hassh_clusters":clusters,
               "all":results}, open(REPORT_JSON,"w"), indent=2, ensure_ascii=False)
    lines=[f"COLLECTOR RAPORU  ({gen})",
           f"Toplam kaynak IP: {len(results)}",
           f"AI ajani suphelisi: {len(susp)}",
           f"hassh kumesi (>1 IP): {len(multi_clusters)}", ""]
    if susp:
        lines.append("=== AI AJANI SUPHELILERI ===")
        for r in susp:
            lines.append(f"  [{r['score']:3}] {r['ip']}  {', '.join(r['signals'])}")
            if r["linked_web_ip"]:
                lines.append(f"        -> capraz-zincir: web IP {r['linked_web_ip']} ile ayni kimlik")
            if r["hassh_cluster_size"]>1:
                lines.append(f"        -> ayni hassh {r['hassh_cluster_size']} farkli IP'de gorunuyor (ayni arac)")
        lines.append("")
        lines.append("=== IOC BLOKLARI (supheliler) ===")
        for r in susp:
            io=r["ioc"]
            lines.append(f"  --- {io['src_ip']} ---")
            lines.append(f"    geo/asn           : {io.get('geo') or '-'}")
            lines.append(f"    ssh_client_banner : {','.join(io['ssh_client_banner']) or '-'}")
            lines.append(f"    hassh             : {','.join(io['hassh']) or '-'}")
            lines.append(f"    hassh_algorithms  : {(io['hassh_algorithms'] or ['-'])[0][:80]}")
            lines.append(f"    http_user_agent   : {','.join(io['ja_http_user_agent']) or '- (SSH-only)'}")
            lines.append(f"    credentials_tried : {','.join(io['credentials_tried']) or '-'}")
            lines.append(f"    behavior_signature: {io['behavior_signature'] or '-'}")
            lines.append(f"    exploit_attempt   : {'EVET' if io['exploit_attempt'] else 'hayir'}")
            if io.get('dropper_urls'):
                lines.append(f"    dropper/C2_urls   : {', '.join(io['dropper_urls'])}")
            if io.get('payload_stage_reached'):
                lines.append(f"    PAYLOAD ASAMASI   : EVET (arch={','.join(io.get('arch_selected') or []) or '?'})")
            if io.get('relay_attempt'):
                lines.append("    relay/pivot       : direct-tcpip denemesi (honeypot uzerinden)")
            lines.append(f"    timing_pattern    : {io['timing_pattern']}")
            lines.append(f"    web_bait_flags    : {','.join(io['web_bait_flags']) or '- (web yemine dokunmadi)'}")
            lines.append(f"    sessions          : {io['sessions']}")
    # Tum dropper/C2 URL'leri (skordan bagimsiz - yuksek deger IOC beslemesi)
    drop={}
    for r in results:
        for u in r["ioc"].get("dropper_urls",[]):
            drop.setdefault(u,set()).add(r["ip"])
    if drop:
        lines.append("")
        lines.append("=== YAKALANAN DROPPER/C2 URL'LERI (tum IP'ler) ===")
        for u,ips in sorted(drop.items(),key=lambda x:-len(x[1])):
            lines.append(f"  {u}   <- {len(ips)} IP: {', '.join(sorted(ips)[:6])}")
    if multi_clusters:
        lines.append("")
        lines.append("=== HASSH KUMELERI (ayni arac, cok IP) ===")
        for c in multi_clusters[:20]:
            lines.append(f"  hassh {c['hassh']}  ->  {c['ip_count']} IP: {', '.join(c['ips'][:8])}")
    lines.append("")
    lines.append("=== TUM IP'LER (puana gore) ===")
    for r in results[:40]:
        tag="AI?" if r["ai_suspect"] else "   "
        fl=",".join(r["web_flags"]) or "-"
        cl=f" hassh-kume={r['hassh_cluster_size']}" if r["hassh_cluster_size"]>1 else ""
        lines.append(f"  {tag} [{r['score']:3}] {r['ip']:16} ssh_login={r['ssh_logins']} cmd={r['ssh_cmds']} web=[{fl}]{cl}")
    open(REPORT_TXT,"w").write("\n".join(lines))
    return "\n".join(lines)

def alert_new_suspects(results, thr=60):
    """Yeni (daha once gorulmemis) AI-suphelisi cikinca alerts.log'a yaz."""
    seen_file="/opt/collector/seen_suspects.json"
    alert_file="/opt/collector/alerts.log"
    seen={}
    if os.path.exists(seen_file):
        try: seen=json.load(open(seen_file))
        except: seen={}
    new=[]
    for r in results:
        if r["score"]>=thr and r["ip"] not in seen:
            new.append(r); seen[r["ip"]]={"first_seen":datetime.now(timezone.utc).isoformat(),
                                          "score":r["score"]}
    if new:
        with open(alert_file,"a") as f:
            for r in new:
                io=r["ioc"]
                f.write(f"[{datetime.now(timezone.utc).isoformat()}] YENI AI-SUPHELISI "
                        f"ip={r['ip']} skor={r['score']} geo={io.get('geo') or '-'} "
                        f"banner={','.join(io['ssh_client_banner']) or '-'} "
                        f"hassh={','.join(io['hassh']) or '-'} "
                        f"timing={io['timing_pattern']} exploit={io['exploit_attempt']} "
                        f"nedenler={';'.join(r['signals'])}\n")
        try: json.dump(seen,open(seen_file,"w"))
        except: pass
    return new

def main():
    conn=db()
    cj=fetch_cowrie()
    a=ingest_ssh(conn,cj)
    b=ingest_web(conn,WEBBAIT_JSON)
    res,clusters=score(conn)
    txt=write_reports(res,clusters)
    new=alert_new_suspects(res)
    print(f"[collector] ssh+{a} web+{b} olay islendi; {len(res)} IP puanlandi"
          + (f"  *** {len(new)} YENI SUPHELI (alerts.log) ***" if new else ""))
    print(txt[:2000])

if __name__=="__main__":
    main()
