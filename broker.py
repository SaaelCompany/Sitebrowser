#!/usr/bin/env python3
import asyncio, base64, hmac, html, json, os, re, secrets, shutil, socket, ssl, subprocess, sys, time
from aiohttp import web

ROOT = "/var/lib/browser"
STATE = os.path.join(ROOT, "sessions.json")
USERS = os.path.join(ROOT, "users")
DOMAIN_FILE = os.path.join(ROOT, "domain")
NGINX_SITE = "/etc/nginx/sites-available/browser"
IMAGE = "kasmweb/chrome:1.19.0"
MAX_SESSIONS = 3
IDLE_SECONDS = 600
MAX_AGE = 12 * 3600
USER_RE = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")
SID_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
AUTH_RE = re.compile(r"^Basic [A-Za-z0-9+/=]+$")
SESSIONS = {}
LOCK = asyncio.Lock()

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

def host_port(name, container_port="6901/tcp"):
    inspected = sh(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", name])
    if inspected.returncode == 0:
        try:
            data = json.loads(inspected.stdout.strip() or "null")
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            for item in data.get(container_port) or []:
                host_port_value = str((item or {}).get("HostPort", ""))
                if host_port_value.isdigit():
                    return int(host_port_value)
    listed = sh(["docker", "port", name, container_port])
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
            port = host_port(sess["name"], "6901/tcp")
            if port:
                sess["port"] = port
                sess["audio"] = host_port(sess["name"], "4901/tcp")
                SESSIONS[sid] = sess
        elif sess.get("name"):
            sh(["docker", "rm", "-f", sess["name"]])
    save()

def read_domain():
    try:
        domain = open(DOMAIN_FILE, encoding="utf-8").read().strip()
    except OSError:
        domain = "ainiout.ru"
    return domain if DOMAIN_RE.match(domain) else "ainiout.ru"

def proxy_named(label, port, auth, root=False):
    rewrite = "        rewrite ^ / break;\n" if root else ""
    host = "127.0.0.1" if root else "$host"
    redirect = "" if root else f"""
        proxy_redirect https://127.0.0.1:{port}/ https://$host/;
        proxy_redirect http://127.0.0.1:{port}/ https://$host/;"""
    return f"""
    location @{label} {{
        internal;
{rewrite}        proxy_pass https://127.0.0.1:{port};
        proxy_ssl_verify off;
        proxy_ssl_server_name on;
        proxy_ssl_name 127.0.0.1;
        proxy_http_version 1.1;
        proxy_set_header Host {host};
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $http_connection;
        proxy_set_header Authorization "{auth}";
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_max_temp_file_size 0;
        tcp_nodelay on;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;{redirect}
        client_max_body_size 50m;
    }}
"""

def session_routes(sessions, key, prefix):
    switches = []
    named = []
    for sess in sessions[:8]:
        sid = str(sess.get("sid", ""))
        auth = str(sess.get("auth", ""))
        try:
            port = int(sess.get(key))
        except (TypeError, ValueError):
            continue
        if not SID_RE.match(sid) or not AUTH_RE.match(auth) or not 1 <= port <= 65535:
            continue
        code = 461 + len(named)
        label = f"{prefix}{len(named)}"
        switches.append(f"            error_page {code} = @{label};")
        switches.append(f'            if ($cookie_sid = "{sid}") {{ return {code}; }}')
        named.append(proxy_named(label, port, auth, root=(key == "audio")))
    route = "\n".join(switches)
    if route:
        route += "\n"
    return route, "".join(named)

def render_site(domain, sessions):
    screen_route, screen_named = session_routes(sessions, "port", "br")
    audio_route, audio_named = session_routes(sessions, "audio", "au")
    if not audio_route:
        audio_route = "            return 404;\n"
        audio_fallback = ""
    else:
        audio_fallback = "            return 404;\n"
    return f"""server {{
    listen 80;
    server_name {domain};
    return 301 https://{domain}$request_uri;
}}
server {{
    listen 443 ssl;
    server_name {domain};
    ssl_certificate /etc/letsencrypt/live/{domain}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/{domain}/privkey.pem;
    location = /login {{
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 60s;
    }}
    location = /starting {{
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 60s;
    }}
    location = /jsmpeg.min.js {{
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
    }}
    location = / {{
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }}
    location = /audio {{
{audio_route}{audio_fallback}    }}
    location / {{
{screen_route}            return 302 /login;
    }}
{screen_named}{audio_named}}}
"""

def publish_nginx():
    routes = [
        {"sid": sid, "port": sess.get("port"), "audio": sess.get("audio"), "auth": sess.get("auth", "")}
        for sid, sess in SESSIONS.items()
    ]
    text = render_site(read_domain(), routes)
    os.makedirs(os.path.dirname(NGINX_SITE), exist_ok=True)
    backup = NGINX_SITE + ".bak"
    if os.path.exists(NGINX_SITE):
        shutil.copy(NGINX_SITE, backup)
    temporary = NGINX_SITE + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(temporary, 0o600)
    os.replace(temporary, NGINX_SITE)
    test = sh(["nginx", "-t"])
    if test.returncode != 0:
        if os.path.exists(backup):
            shutil.copy(backup, NGINX_SITE)
        print(test.stderr.strip() or "nginx config rejected", flush=True)
        return False
    if os.path.exists("/run/nginx.pid"):
        reloaded = sh(["nginx", "-s", "reload"])
        if reloaded.returncode != 0:
            print(reloaded.stderr.strip() or "nginx reload failed", flush=True)
            return False
    return True

def port_busy(port):
    try:
        port = int(port)
    except (TypeError, ValueError):
        return False
    probe = sh(["ss", "-Htn", "state", "established", "dport", "=", f":{port}"])
    if probe.returncode != 0:
        return True
    return bool(probe.stdout.strip())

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
        "--shm-size=2g", "--memory=4g", "--memory-swap=5g", "--cpus=3",
        "-p", "127.0.0.1:0:6901",
        "-p", "127.0.0.1:0:4901",
        "-v", f"{home}:/home/kasm-user",
        "-e", f"VNC_PW={vnc}",
        "-e", "LAUNCH_URL=https://www.google.com",
        "-e", "TZ=Europe/Amsterdam",
        "-e", "VNC_RESOLUTION=1280x720",
        "-e", "START_PULSEAUDIO=1",
        "-e", "KASM_SVC_AUDIO=1",
        IMAGE,
    ])
    if r.returncode != 0:
        raise RuntimeError(r.stderr[-800:] or "docker run failed")
    port = None
    for _ in range(30):
        port = await asyncio.to_thread(host_port, name, "6901/tcp")
        if port or not await asyncio.to_thread(container_up, name):
            break
        await asyncio.sleep(0.5)
    audio = None
    if port:
        for _ in range(20):
            audio = await asyncio.to_thread(host_port, name, "4901/tcp")
            if audio or not await asyncio.to_thread(container_up, name):
                break
            await asyncio.sleep(0.5)
    if not port:
        detail = await asyncio.to_thread(container_failure, name)
        sh(["docker", "rm", "-f", name])
        raise RuntimeError(detail)
    SESSIONS[sid] = {
        "user": user, "name": name, "port": port, "audio": audio, "auth": auth,
        "last": time.time(), "created": time.time(),
    }
    save()
    publish_nginx()
    return sid

def drop(sid, publish=True):
    sess = SESSIONS.pop(sid, None)
    if not sess:
        return False
    sh(["docker", "rm", "-f", sess["name"]])
    save()
    if publish:
        publish_nginx()
    return True

async def reaper():
    while True:
        await asyncio.sleep(20)
        now = time.time()
        async with LOCK:
            removed = False
            touched = False
            for sid, sess in list(SESSIONS.items()):
                if port_busy(sess.get("port")) and now - sess["created"] <= MAX_AGE and container_up(sess["name"]):
                    sess["last"] = now
                    touched = True
                    continue
                if now - sess["last"] > IDLE_SECONDS or now - sess["created"] > MAX_AGE or not container_up(sess["name"]):
                    drop(sid, publish=False)
                    removed = True
            if removed:
                save()
                publish_nginx()
            elif touched:
                save()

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
        own = 1 if sess and container_up(sess["name"]) else 0
        if not (sess and own and sess.get("audio")):
            if running_count() - own >= MAX_SESSIONS:
                return page("Браузер", "<p>Сейчас заняты все 3 браузера. Подожди, пока кто-то выйдет.</p>", 503)
            try:
                sid = await start_container(user)
            except Exception as e:
                return page("Браузер", "<p>Не удалось запустить Chrome.</p><pre>" + html.escape(str(e)) + "</pre>", 500)
        else:
            sess["last"] = time.time()
            save()
            publish_nginx()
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
        logs = html.escape(sh(["docker", "logs", "--tail", "20", sess["name"]]).stderr or "")
        return page("Браузер", f"<p>Chrome остановился.</p><pre>{logs}</pre>", 500)
    return page("Браузер", f"<p>Запускается Chrome для {sess['user']}. Обычно это меньше минуты.</p><meta http-equiv=\"refresh\" content=\"2\">")

SHELL = """<!doctype html>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Браузер</title>
<style>
html,body{margin:0;height:100%;background:#000}
iframe{position:fixed;inset:0;width:100%;height:100%;border:0}
button{position:fixed;right:16px;bottom:16px;z-index:2;padding:10px 14px;border:0;border-radius:999px;background:#efe7d2;color:#161616;font:16px sans-serif}
</style>
<iframe id="view" src="/index.html?autoconnect=1&amp;resize=scale" allow="autoplay; fullscreen"></iframe>
<button id="sound" type="button">Включить звук</button>
<script src="/jsmpeg.min.js"></script>
<script>
var player = null;
function startSound() {
  if (player) return;
  var canvas = document.createElement("canvas");
  canvas.hidden = true;
  document.body.appendChild(canvas);
  player = new JSMpeg.Player("wss://" + location.host + "/audio", {
    canvas: canvas,
    audio: true,
    video: false,
    disableWebAssembly: true,
    pauseWhenHidden: false
  });
  var button = document.getElementById("sound");
  button.textContent = "Звук включён";
}
document.getElementById("sound").addEventListener("click", startSound);
var view = document.getElementById("view");
view.addEventListener("load", function () {
  try {
    view.contentWindow.addEventListener("pointerdown", startSound, {once: true});
  } catch (error) {}
});
</script>
"""

async def home(request):
    if not SESSIONS.get(request.cookies.get("sid", "")):
        raise web.HTTPFound("/login")
    return web.Response(text=SHELL, content_type="text/html", headers={"Cache-Control": "no-store"})

async def jsmpeg(request):
    path = os.path.join(ROOT, "jsmpeg.min.js")
    if not os.path.isfile(path):
        return web.Response(status=404, text="no player")
    return web.FileResponse(path)

async def handle(request):
    if request.path == "/login":
        return await login(request)
    if request.path == "/starting":
        return await starting(request)
    if request.path == "/jsmpeg.min.js":
        return await jsmpeg(request)
    if request.path == "/":
        return await home(request)
    raise web.HTTPFound("/login")

async def init(app):
    load()
    await asyncio.to_thread(publish_nginx)
    app["reaper"] = asyncio.create_task(reaper())

async def cleanup(app):
    app["reaper"].cancel()

app = web.Application(client_max_size=50 * 1024 * 1024)
app.router.add_route("*", "/{tail:.*}", handle)
app.on_startup.append(init)
app.on_cleanup.append(cleanup)

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--write-nginx":
        load()
        raise SystemExit(0 if publish_nginx() else 1)
    web.run_app(app, host="127.0.0.1", port=8080, print=None)
