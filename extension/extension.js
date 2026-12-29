import Clutter from 'gi://Clutter';
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';
import Pango from 'gi://Pango';
import St from 'gi://St';

import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import {ensureActorVisibleInScrollView} from 'resource:///org/gnome/shell/misc/animationUtils.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as MessageTray from 'resource:///org/gnome/shell/ui/messageTray.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';

import {Client} from './client.js';
import * as Text from './text.js';

const MAX_APPS = 6;
const MAX_HOSTS = 6;
const MAX_QUESTIONS = 4;
const SPEED_SECONDS = 2;

function label(text, params = {}) {
    const l = new St.Label({text, y_align: Clutter.ActorAlign.CENTER, ...params});
    l.clutter_text.ellipsize = Pango.EllipsizeMode.MIDDLE;
    return l;
}

// note is dimmed by opacity, so it follows light, dark and custom themes.
const note = (text, params = {}) => label(text, {style_class: 'soc-note', opacity: 180, ...params});

function column(...labels) {
    const box = new St.BoxLayout({orientation: Clutter.Orientation.VERTICAL, x_expand: true, y_align: Clutter.ActorAlign.CENTER});
    labels.forEach(l => box.add_child(l));
    return box;
}

// passive is a line that only holds other things. Making it non-reactive
// instead would grey out everything in it.
const passive = () => new PopupMenu.PopupBaseMenuItem({activate: false, hover: false, can_focus: false});

// row is a menu line with text on the left and buttons on the right.
function row(title, detail, actions) {
    const item = passive();
    item.add_child(column(label(title), ...detail ? [note(detail)] : []));
    const buttons = actions.map(([text, about]) => new St.Button({
        label: text, accessible_name: about, style_class: 'button soc-button',
        can_focus: true, y_align: Clutter.ActorAlign.CENTER,
    }));
    buttons.forEach((button, i) => {
        button.connect('clicked', () => {
            buttons.forEach(b => (b.reactive = false)); // one answer only
            actions[i][2]();
        });
        item.add_child(button);
    });
    return item;
}

function choice(name, about, selected, run) {
    const item = new PopupMenu.PopupMenuItem(name);
    item.setOrnament(selected ? PopupMenu.Ornament.DOT : PopupMenu.Ornament.NONE);
    item.add_child(note(about, {x_expand: true, x_align: Clutter.ActorAlign.END}));
    item.connect('activate', run);
    return item;
}

// submenu is an expandable line. The menu scrolls as a whole, so the submenu's
// own scroller is switched off: on a small screen it would shrink to nothing.
function submenu(name) {
    const item = new PopupMenu.PopupSubMenuMenuItem(name);
    item.menu._needsScrollbar = () => false;
    return item;
}

const Indicator = GObject.registerClass(
class SocIndicator extends PanelMenu.Button {
    _init() {
        super._init(0.5, 'Soc');
        this._openApp = null;
        this._syncing = false;
        this._notifications = new Map(); // question id -> notification

        const box = new St.BoxLayout({style_class: 'panel-status-indicators-box'});
        this._icon = new St.Icon({icon_name: 'security-low-symbolic', style_class: 'system-status-icon'});
        this._badge = new St.Label({y_align: Clutter.ActorAlign.CENTER, visible: false});
        box.add_child(this._icon);
        box.add_child(this._badge);
        this.add_child(box);

        this._build();
        this.menu.connect('open-state-changed', (_menu, open) => this._opened(open));
        this._client = new Client({
            changed: () => this._refresh(),
            prompt: p => this._notify(p),
            failed: message => Main.notifyError('Soc', message),
        });
    }

    _build() {
        this.menu.actor.add_style_class_name('soc-menu');
        const head = passive();
        this._title = label('', {style_class: 'soc-headline'});
        this._detail = note('');
        this._speed = note('');
        head.add_child(column(this._title, this._detail, this._speed));
        this.menu.addMenuItem(head);

        this._start = new PopupMenu.PopupMenuItem('Start watching');
        this._start.connect('activate', () => this._client.start());
        this.menu.addMenuItem(this._start);

        this._questions = new PopupMenu.PopupMenuSection();
        this.menu.addMenuItem(this._questions);

        this._controls = new PopupMenu.PopupMenuSection();
        this._mode = submenu('Mode');
        this._controls.addMenuItem(this._mode);
        this._switches = {};
        for (const [option, text] of [['malware', 'Block malware'], ['trackers', 'Block trackers'], ['capture', 'Record packets']]) {
            const item = new PopupMenu.PopupSwitchMenuItem(text, false);
            item.connect('toggled', (_item, on) => {
                if (!this._syncing)
                    this._client.send('SetOption', option, on).then(() => this._refresh());
            });
            this._switches[option] = item;
            this._controls.addMenuItem(item);
        }
        this._controls.addMenuItem(new PopupMenu.PopupSeparatorMenuItem('Apps today'));
        this._apps = new PopupMenu.PopupMenuSection();
        this._controls.addMenuItem(this._apps);
        this.menu.addMenuItem(this._controls);
        // Everything below the questions scrolls, so an open app stays usable
        // on a small screen.
        this.menu.box.remove_child(this._controls.actor);
        this._scroll = new St.ScrollView({child: this._controls.actor, overlay_scrollbars: true});
        this._scroll.set_policy(St.PolicyType.NEVER, St.PolicyType.AUTOMATIC);
        this.menu.box.add_child(this._scroll);
        global.stage.connectObject('notify::key-focus', () => this._reveal(global.stage.key_focus), this);
        this._show(null, [], []);
    }

    _reveal(actor) {
        if (actor && this.menu.isOpen && this._controls.actor.contains(actor))
            ensureActorVisibleInScrollView(this._scroll, actor);
    }

    _revealApp(item) {
        if (!item.menu.isOpen)
            return;
        this._reveal(item.menu.actor);
        this._reveal(item); // last, so a long list still shows its first line
    }

    _opened(open) {
        this._stopTimer();
        if (!open) {
            this._openApp = null;
            return;
        }
        this._refresh();
        this._timer = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, SPEED_SECONDS, () => {
            this._updateHead().catch(() => {});
            return GLib.SOURCE_CONTINUE;
        });
    }

    _stopTimer() {
        if (this._timer)
            GLib.source_remove(this._timer);
        this._timer = null;
    }

    async _updateHead() {
        const status = await this._client.get('Status');
        if (!this._gone)
            this._head(status);
    }

    // _refresh reloads everything. Calls that arrive meanwhile become one more.
    async _refresh() {
        if (this._gone)
            return;
        if (this._loading) {
            this._again = true;
            return;
        }
        this._loading = true;
        do {
            this._again = false;
            let data = [null, [], []];
            try {
                if (this._client.running) {
                    data = await Promise.all([this._client.get('Status'), this._client.get('Prompts'),
                        this.menu.isOpen ? this._client.get('Apps') : []]);
                }
            } catch (e) {
                console.warn(`Soc: ${e.message}`); // the service stopped while answering
            }
            if (this._gone)
                return;
            if (!this._again) // otherwise this answer is already out of date
                this._show(...data);
        } while (this._again);
        this._loading = false;
    }

    _head(status) {
        const [title, detail, icon] = Text.headline(status);
        this._title.text = title;
        this._detail.text = detail;
        this._speed.text = Text.speed(status);
        this._speed.visible = status !== null;
        this._icon.icon_name = icon;
        const waiting = status?.firewall.prompts ?? 0;
        this._badge.text = `${waiting}`;
        this._badge.visible = waiting > 0;
        this.accessible_name = `Soc: ${title}. ${detail}`;
    }

    _show(status, questions, apps) {
        this._head(status);
        this._start.visible = status === null;
        this._scroll.visible = status !== null;

        const open = new Set(questions.map(q => q.id));
        [...this._notifications].filter(([id]) => !open.has(id)).forEach(([, n]) => n.destroy());
        this._showQuestions(questions);
        if (!status)
            return;

        this._syncing = true;
        this._switches.malware.setToggleState(status.malware.on);
        this._switches.trackers.setToggleState(status.trackers.on);
        this._switches.capture.setToggleState(status.capture.running);
        this._syncing = false;

        const current = status.firewall.mode;
        this._mode.label.text = `Mode: ${Text.modeName(current)}`;
        if (this._shownMode !== current) {
            this._shownMode = current;
            this._mode.menu.removeAll();
            for (const [id, name, about] of Text.MODES)
                this._mode.menu.addMenuItem(choice(name, about, id === current, () => this._client.send('SetMode', id)));
        }
        if (this.menu.isOpen)
            this._showApps(apps);
    }

    _showQuestions(questions) {
        this._questions.removeAll();
        for (const q of questions.slice(0, MAX_QUESTIONS)) {
            this._questions.addMenuItem(row(q.name, q.host, [
                ['Block', `Block ${q.name} from ${q.host}`, () => this._client.send('Answer', q.id, 'block')],
                ['Allow', `Allow ${q.name} to reach ${q.host}`, () => this._client.send('Answer', q.id, 'allow')],
            ]));
        }
        if (questions.length > MAX_QUESTIONS)
            this._questions.addMenuItem(new PopupMenu.PopupMenuItem(`${questions.length - MAX_QUESTIONS} more after these`, {reactive: false}));
        if (questions.length > 0)
            this._questions.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
    }

    _showApps(apps) {
        const reopen = this._openApp;
        this._apps.removeAll(); // closes the open app, which clears _openApp
        this._openApp = reopen;
        if (apps.length === 0)
            this._apps.addMenuItem(new PopupMenu.PopupMenuItem('No connections yet today', {reactive: false}));
        // Keep the app being looked at, even if others have overtaken it.
        const shown = apps.filter((app, i) => i < MAX_APPS || app.app === reopen);
        for (const app of shown) {
            const item = submenu(app.name);
            item.insert_child_below(note(Text.appNote(app)), item.get_last_child());
            for (const [id, name, about] of Text.LEVELS)
                item.menu.addMenuItem(choice(name, about, id === app.level, () => this._client.send('SetLevel', app.app, id)));
            const hosts = new PopupMenu.PopupMenuSection();
            item.menu.addMenuItem(hosts);
            item.menu.connect('open-state-changed', (_menu, isOpen) => {
                if (isOpen) {
                    this._openApp = app.app;
                    this._showHosts(hosts, app, item);
                } else if (this._openApp === app.app) {
                    this._openApp = null;
                }
            });
            item.menu.actor.connect('transitions-completed', () => this._revealApp(item));
            this._apps.addMenuItem(item);
            if (app.app === reopen)
                item.menu.open({animate: false});
        }
    }

    async _showHosts(section, app, item) {
        let hosts = [];
        try {
            hosts = await this._client.get('Hosts', app.app);
        } catch (e) {
            console.warn(`Soc: ${e.message}`);
        }
        if (this._gone || this._openApp !== app.app || !this._apps.box.contains(section.actor) || hosts.length === 0)
            return; // closed or rebuilt while waiting
        section.removeAll();
        section.addMenuItem(new PopupMenu.PopupSeparatorMenuItem('Contacted today'));
        for (const host of hosts.slice(0, MAX_HOSTS)) {
            const [text, decision] = Text.hostAction(host);
            section.addMenuItem(row(host.host, Text.hostNote(host), [
                [text, `${text} ${host.host} for ${app.name}`, () => this._client.send('SetHost', app.app, host.host, decision)],
            ]));
        }
        this._revealApp(item);
    }

    _notify(question) {
        if (!this._source) {
            this._source = new MessageTray.Source({title: 'Soc', iconName: 'security-medium-symbolic'});
            this._source.connect('destroy', () => (this._source = null));
            Main.messageTray.add(this._source);
        }
        const [title, body] = Text.question(question);
        const n = new MessageTray.Notification({source: this._source, title, body, urgency: MessageTray.Urgency.HIGH});
        n.addAction('Block', () => this._client.send('Answer', question.id, 'block'));
        n.addAction('Allow', () => this._client.send('Answer', question.id, 'allow'));
        n.addAction('Always Allow App', () => this._client.send('Answer', question.id, 'standard'));
        n.connect('activated', () => this.menu.open());
        n.connect('destroy', () => this._notifications.delete(question.id));
        this._notifications.set(question.id, n);
        this._source.addNotification(n);
        this._refresh(); // for the number on the panel
    }

    // Not part of _onDestroy: when the whole shell exits, the message list is
    // already gone by then.
    clearNotifications() {
        this._source?.destroy();
    }

    _onDestroy() {
        this._gone = true;
        this._stopTimer();
        this._client.destroy();
        this._controls.destroy(); // the menu cannot find it inside the scroll view
        super._onDestroy();
    }
});

export default class SocExtension extends Extension {
    enable() {
        this._indicator = new Indicator();
        Main.panel.addToStatusArea(this.uuid, this._indicator);
    }

    disable() {
        this._indicator.clearNotifications();
        this._indicator.destroy();
        this._indicator = null;
    }
}
