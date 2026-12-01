"""vpnhub — веб-панель (Flask). Слушает 127.0.0.1:8001, снаружи — nginx с TLS."""
import functools
import hmac
import re
import secrets
import subprocess
import time

from flask import (Flask, Response, abort, flash, jsonify, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash

from . import core

app = Flask(__name__)
app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=12 * 3600,
)
try:
    app.secret_key = core.load()["settings"]["secret_key"]
except Exception:  # до инициализации
    app.secret_key = secrets.token_hex(32)

_fails = {}  # ip -> [count, first_ts]
MAX_FAILS, BLOCK_SEC = 5, 600


def client_ip():
    return request.headers.get("X-Real-IP") or request.remote_addr


@app.context_processor
def inject():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return {"csrf": session["csrf"], "PROTOS": core.PROTOS}


@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = request.form.get("csrf", "")
        if not hmac.compare_digest(token, session.get("csrf", "")):
            abort(400, "CSRF token mismatch")


def login_required(fn):
    @functools.wraps(fn)
    def wrapper(*a, **kw):
        if not session.get("auth"):
            return redirect(url_for("login", next=request.path))
        return fn(*a, **kw)
    return wrapper


@app.after_request
def headers(resp):
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ------------------------------------------------------------------- auth ---
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip = client_ip()
        cnt, ts = _fails.get(ip, [0, time.time()])
        if cnt >= MAX_FAILS and time.time() - ts < BLOCK_SEC:
            flash("Слишком много попыток. Подождите 10 минут.", "error")
            return render_template("login.html"), 429
        st = core.load()
        if (request.form.get("username") == "admin"
                and check_password_hash(st["settings"]["admin_hash"], request.form.get("password", ""))):
            _fails.pop(ip, None)
            session.clear()
            session["auth"] = True
            session.permanent = True
            nxt = request.args.get("next", "")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("index"))
        if time.time() - ts > BLOCK_SEC:
            cnt, ts = 0, time.time()
        _fails[ip] = [cnt + 1, ts]
        time.sleep(1)
        flash("Неверный логин или пароль", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# -------------------------------------------------------------- dashboard ---
@app.route("/")
@login_required
def index():
    st = core.load()
    on = core.online(st)
    return render_template("index.html", st=st, s=st["settings"], online=on, seen=core.last_seen(),
                           services=core.service_status(st))


@app.route("/users", methods=["POST"])
@login_required
def add_user():
    f = request.form
    kind = f.get("kind", "client")
    try:
        u = core.add_user(f.get("name", "").strip(), f.get("proto", ""), kind=kind,
                          lan=f.get("lan", "").strip() or None,
                          full_tunnel=f.get("full_tunnel") == "1",
                          password=f.get("password", "").strip() or None,
                          nat=kind == "router" and f.get("nat") == "1",
                          peer_access=kind == "client" and f.get("peer_access") == "1")
    except core.VpnError as e:
        flash(str(e), "error")
        return redirect(url_for("index"))
    flash("Устройство %s добавлено" % u["name"], "ok")
    return redirect(url_for("user", name=u["name"]))


@app.route("/users/<name>")
@login_required
def user(name):
    st = core.load()
    try:
        u = core.get_user(st, name)
    except core.VpnError:
        abort(404)
    conf = None
    if u["proto"] == "wireguard":
        conf = core.wg_client_config(st, u)
    return render_template("user.html", st=st, s=st["settings"], u=u, conf=conf,
                           peers=core.peer_list(st, exclude=name),
                           online=core.online(st).get(name))


@app.route("/wizard/cudy", methods=["GET", "POST"])
@login_required
def cudy_wizard():
    st = core.load()
    s = st["settings"]
    form = {"name": "cudy1", "firmware": "stock", "mode": "lan", "lan": "192.168.1.0/24", "device_ip": "",
            "nat": "1"}
    if request.method == "POST":
        f = request.form
        form.update({k: f.get(k, "").strip() for k in form})
        form["nat"] = "1" if f.get("nat") == "1" else ""
        try:
            proto = "openvpn" if form["firmware"] == "stock" else "wireguard"
            if proto not in s["enabled"]:
                raise core.VpnError("%s отключён на сервере" % core.PROTOS[proto])
            if form["mode"] == "device":
                if not form["device_ip"]:
                    raise core.VpnError("Укажите IP устройства, например 192.168.1.10")
                lan = form["device_ip"].split("/")[0] + "/32"
            else:
                lan = form["lan"]
            u = core.add_user(form["name"], proto, kind="router", lan=lan, model="cudy", nat=bool(form["nat"]))
        except core.VpnError as e:
            flash(str(e), "error")
            return render_template("cudy_wizard.html", s=s, form=form)
        flash("Роутер Cudy %s создан — следуйте инструкции ниже" % u["name"], "ok")
        return redirect(url_for("guide", name=u["name"], model="cudy"))
    return render_template("cudy_wizard.html", s=s, form=form)


# модель -> (название, поддерживаемые протоколы в порядке рекомендации)
GUIDE_MODELS = {
    "cudy": ("Cudy (LT300, LT400, LT500)", ["openvpn", "wireguard", "l2tp", "pptp"]),
    "teltonika": ("Teltonika (RUT950, RUT240, RUTX)", ["openvpn", "wireguard", "l2tp", "pptp"]),
    "keenetic": ("Keenetic", ["wireguard", "openvpn", "l2tp", "pptp"]),
    # OpenVPN не предлагаем: сервер требует tls-auth, которого нет во многих версиях RouterOS
    "mikrotik": ("MikroTik (RouterOS 7)", ["wireguard", "l2tp", "pptp"]),
    "openwrt": ("OpenWrt", ["wireguard", "openvpn"]),
}


@app.context_processor
def inject_models():
    return {"GUIDE_MODELS": GUIDE_MODELS, "nat_map": core.nat_map}


@app.route("/guides")
@login_required
def guides():
    st = core.load()
    return render_template("guides.html", st=st, s=st["settings"])


@app.route("/users/<name>/cudy")
@login_required
def cudy_guide(name):
    return redirect(url_for("guide", name=name, model="cudy"))


@app.route("/users/<name>/guide/<model>")
@login_required
def guide(name, model):
    st = core.load()
    try:
        u = core.get_user(st, name)
    except core.VpnError:
        abort(404)
    if u["kind"] != "router" or model not in GUIDE_MODELS or u["proto"] not in GUIDE_MODELS[model][1]:
        abort(404)
    script = None
    if model == "mikrotik":
        script = core.mikrotik_script(st, u)
    elif u["proto"] == "wireguard" and model in ("openwrt", "cudy"):
        script = core.wg_openwrt_script(st, u)
    return render_template("router_guide.html", st=st, s=st["settings"], u=u, model=model,
                           model_title=GUIDE_MODELS[model][0], script=script,
                           lan_ip=core.router_lan_ip(u), online=core.online(st).get(name),
                           port=core.user_port(st, u), tunnel_net=core.tunnel_net(st, u),
                           wg_addr=core.wg_address(st, u) if u["proto"] == "wireguard" else None)


@app.route("/users/<name>/extra", methods=["POST"])
@login_required
def set_extra(name):
    raw = re.sub(r"[;\s]+", ",", request.form.get("nets", ""))
    try:
        nets = core.set_extra_nets(name, [x for x in raw.split(",") if x.strip()])
        flash("Доп. подсети: %s" % (", ".join(nets) or "нет"), "ok")
    except core.VpnError as e:
        flash(str(e), "error")
    return redirect(url_for("user", name=name))


@app.route("/users/<name>/peer", methods=["POST"])
@login_required
def set_peer(name):
    on = request.form.get("on") == "1"
    try:
        core.set_peer_access(name, on)
        flash("Полный туннель %s" % ("включён" if on else "выключен"), "ok")
    except core.VpnError as e:
        flash(str(e), "error")
    return redirect(url_for("user", name=name))


@app.route("/users/<name>/title", methods=["POST"])
@login_required
def set_title(name):
    try:
        title = core.set_title(name, request.form.get("title", ""))
    except core.VpnError as e:
        return jsonify(ok=False, error=str(e)), 400
    return jsonify(ok=True, title=title)


@app.template_filter("dn")
def display_name(u):
    return u.get("title") or u["name"]


@app.route("/users/<name>/delete", methods=["POST"])
@login_required
def delete_user(name):
    try:
        core.delete_user(name)
        flash("Устройство %s удалено, доступ отозван" % name, "ok")
    except core.VpnError as e:
        flash(str(e), "error")
    return redirect(url_for("index"))


@app.route("/users/<name>/download/<kind>")
@login_required
def download(name, kind):
    st = core.load()
    try:
        u = core.get_user(st, name)
    except core.VpnError:
        abort(404)
    if u["proto"] == "openvpn" and kind == "ovpn":
        data, fname, mime = core.openvpn_client_config(st, u), name + ".ovpn", "application/x-openvpn-profile"
    elif u["proto"] == "openvpn" and kind == "bundle":
        data, fname, mime = core.openvpn_bundle(st, u), name + ".tar.gz", "application/gzip"
    elif u["proto"] == "wireguard" and kind == "conf":
        data, fname, mime = core.wg_client_config(st, u), name + ".conf", "text/plain"
    else:
        abort(404)
    return Response(data, mimetype=mime,
                    headers={"Content-Disposition": 'attachment; filename="%s"' % fname})


@app.route("/users/<name>/qr.svg")
@login_required
def qr(name):
    st = core.load()
    try:
        u = core.get_user(st, name)
    except core.VpnError:
        abort(404)
    if u["proto"] != "wireguard":
        abort(404)
    r = subprocess.run(["qrencode", "-t", "SVG", "-o", "-", "-m", "2"],
                       input=core.wg_client_config(st, u).encode(), capture_output=True)
    if r.returncode != 0:
        abort(500)
    return Response(r.stdout, mimetype="image/svg+xml")


# --------------------------------------------------------------- settings ---
@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        f = request.form
        action = f.get("action")
        try:
            if action == "password":
                st = core.load()
                if not check_password_hash(st["settings"]["admin_hash"], f.get("current", "")):
                    raise core.VpnError("Текущий пароль неверен")
                if f.get("new") != f.get("new2"):
                    raise core.VpnError("Новые пароли не совпадают")
                core.set_admin_password(f.get("new", ""))
                flash("Пароль изменён", "ok")
            elif action == "general":
                endpoint = f.get("endpoint", "").strip()
                if not endpoint or any(c in endpoint for c in " \"'<>\n"):
                    raise core.VpnError("Укажите корректный IP или домен")
                core.update_settings(endpoint=endpoint, panel_vpn_only=f.get("panel_vpn_only") == "1")
                flash("Настройки сохранены. Конфиги клиентов с новым адресом нужно скачать заново.", "ok")
        except core.VpnError as e:
            flash(str(e), "error")
        return redirect(url_for("settings"))
    st = core.load()
    return render_template("settings.html", st=st, s=st["settings"], services=core.service_status(st))


@app.route("/service/<unit>/restart", methods=["POST"])
@login_required
def restart(unit):
    st = core.load()
    if unit not in core.services(st):
        abort(404)
    r = subprocess.run(["systemctl", "restart", unit], capture_output=True, text=True)
    flash("%s перезапущен" % unit if r.returncode == 0 else "Ошибка: %s" % r.stderr.strip(),
          "ok" if r.returncode == 0 else "error")
    return redirect(request.referrer or url_for("index"))


@app.route("/apply", methods=["POST"])
@login_required
def apply_all():
    try:
        with core.locked():
            core.apply(core.load())
        flash("Конфигурация применена", "ok")
    except core.VpnError as e:
        flash(str(e), "error")
    return redirect(url_for("settings"))


@app.template_filter("netmask")
def fmt_netmask(cidr):
    import ipaddress
    return str(ipaddress.ip_network(cidr).netmask)


@app.template_filter("dt")
def fmt_dt(ts):
    return time.strftime("%d.%m.%Y", time.localtime(ts))


@app.template_filter("ago")
def fmt_ago(ts):
    """unix time → «12 с назад», «5 мин назад», «3 ч назад», «2 дн назад»."""
    if not ts:
        return ""
    d = max(0, int(time.time() - ts))
    if d < 60:
        return "%d с назад" % d
    if d < 3600:
        return "%d мин назад" % (d // 60)
    if d < 86400:
        return "%d ч назад" % (d // 3600)
    return "%d дн назад" % (d // 86400)


@app.template_filter("dtfull")
def fmt_dtfull(ts):
    return time.strftime("%d.%m.%Y %H:%M:%S", time.localtime(ts)) if ts else ""


@app.template_filter("ago_short")
def fmt_ago_short(ts):
    """unix time → «12 с», «1 мин», «3 ч», «2 дн»."""
    if not ts:
        return ""
    d = max(0, int(time.time() - ts))
    if d < 60:
        return "%d с" % d
    if d < 3600:
        return "%d мин" % (d // 60)
    if d < 86400:
        return "%d ч" % (d // 3600)
    return "%d дн" % (d // 86400)
