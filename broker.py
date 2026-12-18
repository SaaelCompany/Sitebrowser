#!/usr/bin/env python3
import asyncio, base64, hmac, html, json, os, re, secrets, shutil, socket, ssl, subprocess, time
import aiohttp
from aiohttp import web

ROOT = "/var/lib/browser"
STATE = os.path.join(ROOT, "sessions.json")
USERS = os.path.join(ROOT, "users")
IMAGE = "kasmweb/chrome:1.19.0"
MAX_SESSIONS = 3
IDLE_SECONDS = 600
MAX_AGE = 12 * 3600
USER_RE = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")
SESSIONS = {}
LOCK = asyncio.Lock()
CLIENT = None
HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade",
}

def save():
    tmp = STATE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(SESSIONS, f)
    os.replace(tmp, STATE)

def sh(args):
    return subprocess.run(args, check=False, capture_output=True, text=True)

def container_up(name):
    r = sh(["docker", "inspect", "-f", "{{.State.Running}}", name])
    return r.returncode == 0 and r.stdout.strip() == "true"

def host_port(name):
    inspected = sh(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", name])
    if inspected.returncode == 0:
        try:
            data = json.loads(inspected.stdout.strip() or "null")
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            for item in data.get("6901/tcp") or []:
                host_port_value = str((item or {}).get("HostPort", ""))
                if host_port_value.isdigit():
                    return int(host_port_value)
    listed = sh(["docker", "port", name, "6901/tcp"])
    for line in (listed.stdout or "").splitlines():
        part = line.strip().split("->")[-1].strip()
        maybe = part.rsplit(":", 1)[-1]
        if maybe.isdigit():
            return int(maybe)
    return None

def container_failure(name):
    state = sh(["docker", "inspect", "-f", "{{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}} error={{.State.Error}}", name])
    logs = sh(["docker", "logs", "--tail", "40", name])
    text = "\n".join(part.strip() for part in (state.stdout, state.stderr, logs.stdout, logs.stderr) if part and part.strip())
    return text[-1200:] or "container has no port"

def load_users():
    found = {}
    if not os.path.exists(USERS):
        return found
    for line in open(USERS, encoding="utf-8"):
        parts = line.strip().split(" ", 1)
        if len(parts) == 2 and USER_RE.match(parts[0]):
            found[parts[0]] = parts[1]
    return found

def valid_login(user, password):
    stored = load_users().get(user)
    if stored is None:
        hmac.compare_digest(password, "missing-account")
        return False
    return hmac.compare_digest(password, stored)

def load():
    if not os.path.exists(STATE):
        return
    try:
        data = json.load(open(STATE, encoding="utf-8"))
    except Exception:
        return
    for sid, sess in data.items():
        if sess.get("user") and container_up(sess["name"]):
            port = host_port(sess["name"])
            if port:
                sess["port"] = port
                SESSIONS[sid] = sess
        elif sess.get("name"):
            sh(["docker", "rm", "-f", sess["name"]])
    save()

def service_ready(port):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection(("127.0.0.1", port), 1) as raw:
            with ctx.wrap_socket(raw, server_hostname="localhost") as sock:
                sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                return sock.recv(32).startswith(b"HTTP/")
    except OSError:
        return False

def clear_locks(profile):
    for lock in ("SingletonLock", "SingletonSocket", "SingletonCookie"):
        path = os.path.join(profile, lock)
        if os.path.lexists(path):
            os.remove(path)

def page(title, body, status=200):
    html = f"""<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<style>
body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#101114;color:#f4f1ea;font:18px/1.45 sans-serif}}
section{{width:min(420px,92vw)}}
input{{width:100%;box-sizing:border-box;margin:8px 0;padding:12px;font:inherit;border-radius:10px;border:0}}
button{{width:100%;margin-top:8px;padding:12px;font:inherit;border:0;border-radius:10px;background:#efe7d2;color:#161616}}
</style><section>{body}</section>"""
    return web.Response(text=html, content_type="text/html", status=status)

def login_form(error=""):
    msg = f"<p>{error}</p>" if error else "<p>У каждой учётки свой Chrome.</p>"
    form = (
        '<form method="post" action="/login">'
        '<input name="username" placeholder="Имя" autocapitalize="none" autocomplete="username" autofocus>'
        '<input type="password" name="password" placeholder="Пароль" autocomplete="current-password">'
        '<button>Войти</button></form>'
    )
    return page("Браузер", msg + form)

def find_user(user):
    for sid, sess in SESSIONS.items():
        if sess.get("user") == user:
            return sid, sess
    return None, None

def running_count():
    return sum(1 for sess in SESSIONS.values() if container_up(sess["name"]))

async def start_container(user):
    old_sid, old = find_user(user)
    if old:
        sh(["docker", "rm", "-f", old["name"]])
        SESSIONS.pop(old_sid, None)
    sid = secrets.token_urlsafe(24)
    name = f"br-{user}"
    home = os.path.join(ROOT, "homes", user)
    os.makedirs(home, exist_ok=True)
    stray = os.path.join(home, "chrome")
    if os.path.isdir(stray) and not os.path.isdir(os.path.join(home, ".config")):
        shutil.rmtree(stray)
    os.chown(home, 1000, 1000)
    os.chmod(home, 0o700)
    clear_locks(os.path.join(home, ".config", "google-chrome"))
    sh(["docker", "rm", "-f", name])
    vnc = secrets.token_hex(12)
    auth = "Basic " + base64.b64encode(f"kasm_user:{vnc}".encode()).decode()
    r = await asyncio.to_thread(sh, [
        "docker", "run", "-d", "--name", name,
        "--label", "browser.session=1", "--label", f"browser.user={user}",
        "--shm-size=1g", "--memory=3g", "--memory-swap=3g", "--cpus=2", "--pids-limit=1024",
        "-p", "127.0.0.1:0:6901",
        "-v", f"{home}:/home/kasm-user",
        "-e", f"VNC_PW={vnc}", "-e", "LAUNCH_URL=https://www.google.com", "-e", "TZ=Europe/Amsterdam",
        IMAGE,
    ])
    if r.returncode != 0:
        raise RuntimeError(r.stderr[-800:] or "docker run failed")
    port = None
    for _ in range(30):
        port = await asyncio.to_thread(host_port, name)
        if port:
            break
        if not await asyncio.to_thread(container_up, name):
            break
        await asyncio.sleep(0.5)
    if not port:
        detail = await asyncio.to_thread(container_failure, name)
        sh(["docker", "rm", "-f", name])
        raise RuntimeError(detail)
    SESSIONS[sid] = {
        "user": user, "name": name, "port": port, "auth": auth,
        "last": time.time(), "created": time.time(),
    }
    save()
    return sid

def drop(sid):
    sess = SESSIONS.pop(sid, None)
    if sess:
        sh(["docker", "rm", "-f", sess["name"]])
        save()

async def reaper():
    while True:
        await asyncio.sleep(20)
        now = time.time()
        async with LOCK:
            for sid, sess in list(SESSIONS.items()):
                if now - sess["last"] > IDLE_SECONDS or now - sess["created"] > MAX_AGE or not container_up(sess["name"]):
                    drop(sid)

def rewrite(value, port):
    for prefix in (f"https://127.0.0.1:{port}", f"http://127.0.0.1:{port}"):
        if value.startswith(prefix):
            return value[len(prefix):] or "/"
    return value

async def http_proxy(request, sess):
    url = f"https://127.0.0.1:{sess['port']}{request.rel_url}"
    headers = {k: v for k, v in request.headers.items() if k.lower() not in HOP}
    headers["Authorization"] = sess["auth"]
    data = await request.read()
    try:
        resp = await CLIENT.request(request.method, url, headers=headers, data=data, allow_redirects=False)
    except Exception:
        return page("Браузер", "<p>Chrome ещё поднимается. Обнови страницу через несколько секунд.</p>", 503)
    sr = web.StreamResponse(status=resp.status)
    for k, v in resp.headers.items():
        if k.lower() in HOP:
            continue
        if k.lower() == "location":
            v = rewrite(v, sess["port"])
        sr.headers.add(k, v)
    await sr.prepare(request)
    try:
        async for chunk in resp.content.iter_chunked(65536):
            await sr.write(chunk)
    finally:
        resp.release()
    await sr.write_eof()
    return sr

async def touch_loop(ws, sess):
    while not ws.closed:
        sess["last"] = time.time()
        await asyncio.sleep(5)

def offered_protocols(request):
    raw = request.headers.get("Sec-WebSocket-Protocol", "")
    return [part.strip() for part in raw.split(",") if part.strip()]

async def ws_proxy(request, sess):
    offered = offered_protocols(request)
    url = f"wss://127.0.0.1:{sess['port']}{request.rel_url}"
    headers = {"Authorization": sess["auth"]}
    cookie = request.headers.get("Cookie")
    if cookie:
        headers["Cookie"] = cookie
    try:
        ws_client = await CLIENT.ws_connect(
            url,
            headers=headers,
            protocols=offered,
            ssl=False,
            max_msg_size=64 * 1024 * 1024,
            heartbeat=None,
            timeout=60,
            compress=0,
        )
    except Exception as exc:
        print(f"ws upstream failed user={sess.get('user')} {type(exc).__name__}: {exc}", flush=True)
        return web.Response(status=502, text="browser websocket failed")

    selected = ws_client.protocol
    ws_server = web.WebSocketResponse(
        protocols=[selected] if selected else offered,
        max_msg_size=64 * 1024 * 1024,
        compress=False,
        heartbeat=None,
        timeout=60,
    )
    try:
        await ws_server.prepare(request)
    except Exception as exc:
        print(f"ws browser handshake failed user={sess.get('user')}: {exc}", flush=True)
        await ws_client.close()
        raise

    async def pump(src, dst):
        async for msg in src:
            sess["last"] = time.time()
            if msg.type == aiohttp.WSMsgType.TEXT:
                await dst.send_str(msg.data)
            elif msg.type == aiohttp.WSMsgType.BINARY:
                await dst.send_bytes(msg.data)
            elif msg.type in (aiohttp.WSMsgType.PING, aiohttp.WSMsgType.PONG):
                continue
            else:
                break

    touch = asyncio.create_task(touch_loop(ws_server, sess))
    try:
        await asyncio.gather(pump(ws_server, ws_client), pump(ws_client, ws_server))
    finally:
        touch.cancel()
        await ws_client.close()
        if not ws_server.closed:
            await ws_server.close()
    return ws_server

async def login(request):
    if request.method == "GET":
        return login_form()
    form = await request.post()
    user = form.get("username", "").strip().lower()
    password = form.get("password", "")
    if not USER_RE.match(user) or not valid_login(user, password):
        await asyncio.sleep(1)
        return login_form("Неверное имя или пароль")
    async with LOCK:
        sid, sess = find_user(user)
        if not (sess and container_up(sess["name"])):
            if running_count() >= MAX_SESSIONS:
                return page("Браузер", "<p>Сейчас заняты все 3 браузера. Подожди, пока кто-то выйдет.</p>", 503)
            try:
                sid = await start_container(user)
            except Exception as e:
                return page("Браузер", "<p>Не удалось запустить Chrome.</p><pre>" + html.escape(str(e)) + "</pre>", 500)
        else:
            sess["last"] = time.time()
            save()
    resp = web.HTTPFound("/starting")
    resp.set_cookie("sid", sid, httponly=True, secure=True, samesite="Lax", max_age=MAX_AGE, path="/")
    return resp

async def starting(request):
    sess = SESSIONS.get(request.cookies.get("sid", ""))
    if not sess:
        raise web.HTTPFound("/login")
    if service_ready(sess["port"]):
        raise web.HTTPFound("/")
    if not container_up(sess["name"]):
        logs = sh(["docker", "logs", "--tail", "20", sess["name"]]).stderr
        return page("Браузер", f"<p>Chrome остановился.</p><pre>{logs}</pre>", 500)
    return page("Браузер", f"<p>Запускается Chrome для {sess['user']}. Обычно это меньше минуты.</p><meta http-equiv=\"refresh\" content=\"2\">")

async def handle(request):
    if request.path == "/login":
        return await login(request)
    if request.path == "/starting":
        return await starting(request)
    sess = SESSIONS.get(request.cookies.get("sid", ""))
    if not sess or not container_up(sess.get("name", "")):
        raise web.HTTPFound("/login")
    sess["last"] = time.time()
    if request.headers.get("Upgrade", "").lower() == "websocket":
        return await ws_proxy(request, sess)
    return await http_proxy(request, sess)

async def init(app):
    global CLIENT
    CLIENT = aiohttp.ClientSession(
        auto_decompress=False,
        timeout=aiohttp.ClientTimeout(total=None, sock_connect=15),
        connector=aiohttp.TCPConnector(ssl=False),
    )
    load()
    app["reaper"] = asyncio.create_task(reaper())

async def cleanup(app):
    app["reaper"].cancel()
    await CLIENT.close()

app = web.Application(client_max_size=50 * 1024 * 1024)
app.router.add_route("*", "/{tail:.*}", handle)
app.on_startup.append(init)
app.on_cleanup.append(cleanup)

if __name__ == "__main__":
    web.run_app(app, host="127.0.0.1", port=8080, print=None)
