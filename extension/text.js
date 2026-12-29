// Wording and formatting. No shell imports, so it can be tested with gjs.

export const MODES = [
    ['observe', 'Observe', 'Log everything, allow undecided apps'],
    ['ask', 'Ask', 'Block undecided apps until you answer'],
    ['lockdown', 'Lockdown', 'Block undecided apps without asking'],
];

export const LEVELS = [
    ['full', 'Full', 'Everything except malware'],
    ['standard', 'Standard', 'No malware or trackers'],
    ['limited', 'Limited', 'Only addresses you allow'],
    ['blocked', 'Blocked', 'Nothing'],
    ['unset', 'Undecided', 'Follow the current mode'],
];

const nameOf = (table, id) => table.find(row => row[0] === id)?.[1] ?? id;
export const modeName = id => nameOf(MODES, id);
export const levelName = id => nameOf(LEVELS, id);

export const count = (n, one, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;

export function size(bytes) {
    for (const unit of ['B', 'KB', 'MB']) {
        if (bytes < 1000)
            return `${bytes < 10 && unit !== 'B' ? bytes.toFixed(1) : Math.round(bytes)} ${unit}`;
        bytes /= 1000;
    }
    return `${bytes.toFixed(1)} GB`;
}

// headline returns [title, detail, icon] for the panel and the top of the menu.
export function headline(status) {
    if (!status)
        return ['Not running', 'Your traffic is not being watched', 'security-low-symbolic'];
    const fw = status.firewall;
    if (!fw.connected)
        return ['Firewall not connected', 'OpenSnitch is not reporting, so nothing is blocked', 'security-low-symbolic'];
    const detail = `${count(fw.connections, 'connection')} today, ${fw.blocked.toLocaleString()} blocked`;
    if (fw.prompts > 0)
        return [count(fw.prompts, 'app is waiting', 'apps are waiting'), detail, 'security-medium-symbolic'];
    return [`${modeName(fw.mode)} mode`, detail, 'security-high-symbolic'];
}

export function speed(status) {
    const net = status?.net;
    if (!net?.iface)
        return 'Offline';
    return `↓ ${size(net.rx_rate)}/s   ↑ ${size(net.tx_rate)}/s on ${net.iface}`;
}

// appNote is the short text beside an app: the decision first, then warnings.
export function appNote(app) {
    if (app.level !== 'unset')
        return levelName(app.level);
    if (app.trackers > 0)
        return count(app.trackers, 'tracker hit');
    if (app.blocked > 0)
        return `${app.blocked.toLocaleString()} blocked`;
    return count(app.count, 'connection');
}

export function hostNote(host) {
    const parts = [];
    if (host.category === 'trackers')
        parts.push('tracker');
    else if (host.category)
        parts.push(host.category);
    if (host.decision)
        parts.push(host.decision === 'allow' ? 'allowed' : 'blocked');
    else if (host.blocked > 0)
        parts.push(host.blocked === host.count ? 'blocked' : `${host.blocked} of ${host.count} blocked`);
    return parts.join(', ');
}

// hostAction is the button beside a destination: [label, decision to send].
export function hostAction(host) {
    if (host.decision)
        return ['Undo', 'forget'];
    return host.blocked > 0 && host.blocked === host.count ? ['Allow', 'allow'] : ['Block', 'block'];
}

export function question(p) {
    const what = {trackers: ' This is a known tracker.', malware: ' This is on a malware list.'}[p.category] ?? '';
    return [`${p.name} wants to connect`, `To ${p.host}, port ${p.port}.${what}`];
}
