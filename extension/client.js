// Talks to socd over the session bus. Every call is asynchronous, because
// waiting here would freeze the whole desktop.
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

const NAME = 'io.github.UbaidBinWaris.Soc';
const PATH = '/io/github/UbaidBinWaris/Soc';

const Proxy = Gio.DBusProxy.makeProxyWrapper(`<node><interface name="${NAME}">
  <method name="Status"><arg type="s" direction="out"/></method>
  <method name="Apps"><arg type="s" direction="out"/></method>
  <method name="Prompts"><arg type="s" direction="out"/></method>
  <method name="Hosts"><arg type="s" direction="in"/><arg type="s" direction="out"/></method>
  <method name="SetMode"><arg type="s" direction="in"/></method>
  <method name="SetLevel"><arg type="s" direction="in"/><arg type="s" direction="in"/></method>
  <method name="SetHost"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="s" direction="in"/></method>
  <method name="Answer"><arg type="s" direction="in"/><arg type="s" direction="in"/></method>
  <method name="SetOption"><arg type="s" direction="in"/><arg type="b" direction="in"/></method>
  <signal name="Changed"/>
  <signal name="Prompt"><arg type="s"/></signal>
</interface></node>`);

export class Client {
    constructor({changed, prompt, failed}) {
        this._failed = failed;
        this._proxy = new Proxy(Gio.DBus.session, NAME, PATH, () => changed(), null,
            Gio.DBusProxyFlags.DO_NOT_AUTO_START | Gio.DBusProxyFlags.DO_NOT_LOAD_PROPERTIES);
        this._owner = this._proxy.connect('notify::g-name-owner', () => changed());
        this._signals = [
            this._proxy.connectSignal('Changed', () => changed()),
            this._proxy.connectSignal('Prompt', (_proxy, _sender, [json]) => prompt(JSON.parse(json))),
        ];
    }

    get running() {
        return this._proxy?.g_name_owner != null;
    }

    async get(method, ...args) {
        const [json] = await this._proxy[`${method}Async`](...args);
        return JSON.parse(json) ?? [];
    }

    // send makes a change and reports a failure to the user.
    async send(method, ...args) {
        try {
            await this._proxy[`${method}Async`](...args);
        } catch (e) {
            Gio.DBusError.strip_remote_error(e);
            this._failed(e.message);
        }
    }

    // start also helps when the service runs but does not answer: RestartUnit
    // starts a stopped service, and StartUnit would leave a running one alone.
    async start() {
        try {
            await new Promise((resolve, reject) => {
                Gio.DBus.session.call('org.freedesktop.systemd1', '/org/freedesktop/systemd1',
                    'org.freedesktop.systemd1.Manager', 'RestartUnit',
                    new GLib.Variant('(ss)', ['socd.service', 'replace']), null,
                    Gio.DBusCallFlags.NONE, 10000, null, (bus, result) => {
                        try {
                            resolve(bus.call_finish(result));
                        } catch (e) {
                            reject(e);
                        }
                    });
            });
        } catch (e) {
            Gio.DBusError.strip_remote_error(e);
            this._failed(`Could not start the service: ${e.message}`);
        }
    }

    destroy() {
        this._proxy.disconnect(this._owner);
        this._signals.forEach(id => this._proxy.disconnectSignal(id));
        this._proxy = null;
    }
}
