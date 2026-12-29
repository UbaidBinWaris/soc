"""mitmproxy addon: records which kinds of personal data go to which site.

Stores host names, counts and labels. Never paths, bodies or matched values.
"""
import json
import os
import re
from urllib.parse import parse_qsl, urlsplit

from mitmproxy import ctx

from scan import Scanner

# Connections to these are passed through unopened.
PRIVATE = re.compile(
    r"bank|(^|\.)(hbl|ubl|ubldigital|mcb|meezan\w*|alfalah|jsbl|nayapay|sadapay|jazzcash|easypaisa|nadra"
    r"|paypal|paypalobjects|wise|payoneer|skrill|revolut|monzo|n26|stripe|checkout|adyen|braintree\w*|klarna"
    r"|visa|mastercard|americanexpress|chase|citi|hsbc|sc|barclays|wellsfargo|capitalone|coinbase|binance|kraken)\.",
    re.I)


class Inspector:
    def __init__(self, settings, state_file):
        self.scanner = Scanner(settings["personal"], settings["exact"])
        self.never = [h.lower().lstrip("*.") for h in settings["never_open"]]
        self.state_file = state_file
        self.hosts, self.pinned, self.clients, self.port, self.last = {}, set(), 0, 0, None

    def private(self, host):
        host = (host or "").lower()
        return bool(PRIVATE.search(host)) or any(host == h or host.endswith("." + h) for h in self.never)

    def host(self, name):
        return self.hosts.setdefault((name or "unknown").lower(), {"requests": 0, "sent": 0, "found": {}})

    def add(self, host, where, labels):
        for label in labels:
            places = self.host(host)["found"].setdefault(label, [])
            if where not in places:
                places.append(where)

    def save(self):
        text = json.dumps({"port": self.port, "clients": self.clients, "hosts": self.hosts})
        if text == self.last:
            return
        self.last = text
        with open(self.state_file + ".new", "w", opener=lambda p, f: os.open(p, f, 0o600)) as f:
            f.write(text)
        os.replace(self.state_file + ".new", self.state_file)

    # --- mitmproxy events ---

    def running(self):
        import asyncio
        self.port = ctx.master.addons.get("proxyserver").listen_addrs()[0][1]
        self.save()

        async def keep_saving():
            while True:
                await asyncio.sleep(0.5)
                self.save()
        self.task = asyncio.get_running_loop().create_task(keep_saving())

    def done(self):
        self.save()

    def client_connected(self, client):
        self.clients += 1

    def client_disconnected(self, client):
        self.clients -= 1

    def tls_clienthello(self, data):
        address = data.context.server.address
        name = data.client_hello.sni or (address[0] if address else "")
        if self.private(name) or name in self.pinned:
            data.ignore_connection = True
            host = self.host(name)
            host["closed"] = "private" if self.private(name) else "refused"
            host["requests"] += 1

    def tls_failed_client(self, data):
        # The app does not accept the inspection certificate. Leave this site
        # alone from now on, so the app's next attempt works.
        name = data.conn.sni or ""
        self.pinned.add(name)
        self.host(name)["closed"] = "refused"

    def responseheaders(self, flow):
        flow.response.stream = True  # only what is sent matters, so do not hold replies back

    def request(self, flow):
        r = flow.request
        name = r.pretty_host
        host = self.host(name)
        host["requests"] += 1
        host["sent"] += int(r.headers.get("content-length", 0) or 0) if r.raw_content is None else len(r.raw_content)
        if self.private(name):
            host["closed"] = "private"
            return
        if r.scheme == "http":
            host["unencrypted"] = True
        url = urlsplit(r.path)
        self.add(name, "address", self.scanner.text(url.path) | self.scanner.pairs(parse_qsl(url.query)))
        self.add(name, "headers", self.scanner.headers(r.headers.items(multi=True)))
        if r.raw_content is None:
            self.add(name, "body", {"Large upload (not read)"})
        elif r.raw_content:
            body = r.get_content(strict=False)
            self.add(name, "body", self.scanner.body(body, r.headers.get("content-type", "").lower()))

    def websocket_message(self, flow):
        message = flow.websocket.messages[-1]
        name = flow.request.pretty_host
        if message.from_client and not self.private(name):
            self.host(name)["sent"] += len(message.content)
            self.add(name, "live connection", self.scanner.body(message.content))
        flow.websocket.messages[:] = flow.websocket.messages[-1:]  # do not keep the rest in memory


with open(os.environ["SOC_INSPECT_SETTINGS"]) as f:
    addons = [Inspector(json.load(f), os.environ["SOC_INSPECT_STATE"])]
