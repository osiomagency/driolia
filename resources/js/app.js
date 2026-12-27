import htmx from 'htmx.org';

window.htmx = htmx;
// A form that is refused comes back with its errors.
htmx.config.responseHandling.unshift({ code: '422', swap: true });

// What refreshes itself waits while nobody looks at it. Not a filter in `hx-trigger`: htmx would run it as code.
document.addEventListener('htmx:beforeRequest', (event) => {
    const isPolling = !event.detail.requestConfig.triggeringEvent && /\bevery\b/.test(event.detail.elt.getAttribute('hx-trigger') ?? '');

    if (document.hidden && isPolling) {
        event.preventDefault();
    }
});

const SUMMARY_SEPARATOR = '\x1e';
const ANSI_SEQUENCES = /\x1b\[[0-9;?]*[A-Za-z]/g;

const csrfToken = () => document.querySelector('meta[name="csrf-token"]')?.content ?? '';

/**
 * Run a command on one server and report its output as it arrives.
 * Resolves with the summary sent at the end of the stream.
 */
async function streamCommand(url, command, onChunk) {
    let response;

    try {
        response = await fetch(url, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Accept: 'application/json',
                'X-CSRF-TOKEN': csrfToken(),
            },
            body: JSON.stringify({ command }),
        });
    } catch {
        return { error: 'Le panel est injoignable.' };
    }

    if (!response.ok) {
        const body = await response.json().catch(() => null);

        // The panel wants to know that it is still the same person: it comes back here afterwards.
        if (body?.confirm_url) {
            location.assign(body.confirm_url);
        }

        return { error: body?.message ?? `Le panel a répondu ${response.status}.` };
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let summary = null;

    for (;;) {
        const chunk = await reader.read().catch(() => null);

        if (chunk === null || chunk.done) {
            break;
        }

        const text = decoder.decode(chunk.value, { stream: true });

        if (summary !== null) {
            summary += text;
            continue;
        }

        const separatorAt = text.indexOf(SUMMARY_SEPARATOR);

        if (separatorAt === -1) {
            onChunk(text.replace(ANSI_SEQUENCES, ''));
        } else {
            onChunk(text.slice(0, separatorAt).replace(ANSI_SEQUENCES, ''));
            summary = text.slice(separatorAt + 1);
        }
    }

    try {
        return JSON.parse(summary ?? '');
    } catch {
        return { error: 'La réponse du serveur a été interrompue.' };
    }
}

function describeSummary(summary) {
    if (summary.error) {
        return { text: summary.error, ok: false };
    }

    const seconds = (summary.duration_ms / 1000).toFixed(1).replace('.', ',');

    if (summary.timed_out) {
        return { text: `Délai dépassé après ${seconds} s : la commande tourne peut-être encore sur le serveur.`, ok: false };
    }

    if (summary.exit_code === 0) {
        return { text: `Terminé en ${seconds} s`, ok: true };
    }

    return { text: `Échec (code ${summary.exit_code ?? 'inconnu'}) après ${seconds} s`, ok: false };
}

function append(output, text, className) {
    const stickToBottom = output.scrollHeight - output.scrollTop - output.clientHeight < 40;
    const node = document.createElement('span');

    node.textContent = text;

    if (className) {
        node.className = className;
    }

    output.append(node);

    if (stickToBottom) {
        output.scrollTop = output.scrollHeight;
    }
}

function setUpTerminal(terminal) {
    const form = terminal.querySelector('[data-terminal-form]');
    const input = form.querySelector('input[name="command"]');
    const button = form.querySelector('button[type="submit"]');
    const output = terminal.querySelector('[data-terminal-output]');

    terminal.querySelectorAll('[data-terminal-fill]').forEach((shortcut) => {
        shortcut.addEventListener('click', () => {
            input.value = shortcut.dataset.terminalFill;
            input.focus();
        });
    });

    form.addEventListener('submit', async (event) => {
        event.preventDefault();

        const command = input.value.trim();

        if (command === '' || button.disabled) {
            return;
        }

        button.disabled = true;
        input.value = '';
        output.querySelector('[data-terminal-placeholder]')?.remove();
        append(output, `$ ${command}\n`, 'text-ok');

        const summary = describeSummary(await streamCommand(terminal.dataset.url, command, (text) => append(output, text)));

        append(output, `\n${summary.text}\n\n`, summary.ok ? 'text-ink-3' : 'text-bad');
        output.scrollTop = output.scrollHeight;
        button.disabled = false;
        input.focus();
    });
}

function setUpFleet(fleet) {
    const form = fleet.querySelector('[data-fleet-form]');
    const input = form.querySelector('input[name="command"]');
    const button = form.querySelector('button[type="submit"]');
    const results = fleet.querySelector('[data-fleet-results]');
    const template = fleet.querySelector('template');

    const boxesIn = (part) => [...part.querySelectorAll('input[name="servers"]')];
    const updateGroups = () => {
        fleet.querySelectorAll('[data-fleet-group-toggle]').forEach((toggle) => {
            const boxes = boxesIn(toggle.closest('[data-fleet-group]'));
            const checked = boxes.filter((box) => box.checked).length;

            toggle.checked = checked === boxes.length;
            toggle.indeterminate = checked > 0 && checked < boxes.length;
        });
    };

    fleet.querySelector('[data-fleet-toggle]')?.addEventListener('click', () => {
        const boxes = boxesIn(fleet);
        const allChecked = boxes.every((box) => box.checked);

        boxes.forEach((box) => (box.checked = !allChecked));
        updateGroups();
    });

    fleet.addEventListener('change', ({ target }) => {
        if (target.matches('[data-fleet-group-toggle]')) {
            boxesIn(target.closest('[data-fleet-group]')).forEach((box) => (box.checked = target.checked));
        }

        updateGroups();
    });
    updateGroups();

    form.addEventListener('submit', async (event) => {
        event.preventDefault();

        const command = input.value.trim();
        const targets = [...fleet.querySelectorAll('input[name="servers"]:checked')];

        if (command === '' || targets.length === 0 || button.disabled) {
            return;
        }

        button.disabled = true;
        results.replaceChildren();

        await Promise.all(
            targets.map(async (target) => {
                const panel = template.content.firstElementChild.cloneNode(true);
                const status = panel.querySelector('[data-fleet-status]');
                const output = panel.querySelector('[data-terminal-output]');

                panel.querySelector('[data-fleet-name]').textContent = target.dataset.name;
                results.append(panel);

                const summary = describeSummary(await streamCommand(target.dataset.url, command, (text) => append(output, text)));

                status.textContent = summary.text;
                status.className = summary.ok ? 'text-xs font-medium text-ok' : 'text-xs font-medium text-bad';
            }),
        );

        button.disabled = false;
    });
}

/** Installs the updates of a server, then reads its inventory again. */
async function installUpdates(button) {
    if (!window.confirm(button.dataset.question)) {
        return;
    }

    const panel = document.querySelector('[data-updates-output]');
    const status = panel.querySelector('[data-updates-status]');
    const output = panel.querySelector('[data-terminal-output]');

    button.disabled = true;
    panel.hidden = false;
    output.replaceChildren();
    status.className = 'text-xs text-ink-3';
    status.textContent = 'En cours…';

    const summary = describeSummary(await streamCommand(button.dataset.installUpdates, '', (text) => append(output, text)));

    status.textContent = summary.text;
    status.className = summary.ok ? 'text-xs font-medium text-ok' : 'text-xs font-medium text-bad';
    button.disabled = false;
    htmx.ajax('POST', button.dataset.inventoryUrl, '#inventory-panel');
}

document.addEventListener('click', (event) => {
    const button = event.target.closest('[data-install-updates]');

    if (button) {
        installUpdates(button);
    }
});

document.addEventListener('click', async (event) => {
    const button = event.target.closest('[data-copy]');

    if (button) {
        const label = button.textContent;

        await navigator.clipboard.writeText(document.querySelector(button.dataset.copy).textContent.trim());
        button.textContent = 'Copié';
        setTimeout(() => (button.textContent = label), 1500);
    }

    const opener = event.target.closest('[data-open-dialog]');

    if (opener) {
        document.querySelector(opener.dataset.openDialog).showModal();
    }

    event.target.closest('[data-close-dialog]')?.closest('dialog').close();
});

// What was typed in a dialog, a key for example, does not stay in the page once it is closed.
document.addEventListener(
    'close',
    ({ target }) => {
        if (target.matches('dialog[data-forgets]')) {
            target.querySelector('form').reset();
            target.querySelector('[role=alert]').textContent = '';
        }
    },
    true,
);

// data-fill='{"port": "443"}' fills the form around the button, or starts afresh the one of the dialog it opens.
document.addEventListener('click', (event) => {
    const button = event.target.closest('[data-fill]');

    if (!button) {
        return;
    }

    const form = button.form ?? document.querySelector(`${button.dataset.openDialog} form`);

    if (!button.form) {
        form.reset();
        form.querySelectorAll('[aria-invalid]').forEach((field) => {
            field.removeAttribute('aria-invalid');
            document.getElementById(field.getAttribute('aria-describedby'))?.remove();
        });
    }

    Object.entries(JSON.parse(button.dataset.fill)).forEach(([name, value]) => (form.elements[name].value = value));
});

document.addEventListener('submit', (event) => {
    const question = event.target.dataset?.confirm;

    if (question && !window.confirm(question)) {
        event.preventDefault();

        return;
    }

    if (event.target.method === 'post' && !event.defaultPrevented) {
        event.submitter?.setAttribute('aria-busy', 'true');
    }
});

// Coming back with the browser's back button restores the page as it was left.
window.addEventListener('pageshow', () => {
    document.querySelectorAll('[aria-busy="true"]').forEach((button) => button.removeAttribute('aria-busy'));
});

/**
 * Theme: "system" follows the device, the other two are remembered.
 */
function applyTheme(theme) {
    if (theme === 'system') {
        delete document.documentElement.dataset.theme;
        localStorage.removeItem('theme');
    } else {
        document.documentElement.dataset.theme = theme;
        localStorage.setItem('theme', theme);
    }

    document.querySelectorAll('[data-theme-option]').forEach((option) => {
        option.setAttribute('aria-pressed', String(option.dataset.themeOption === theme));
    });
}

document.querySelectorAll('[data-theme-option]').forEach((option) => {
    option.addEventListener('click', () => applyTheme(option.dataset.themeOption));
});
applyTheme(document.documentElement.dataset.theme ?? 'system');

/**
 * Sidebar: always visible on wide screens, a drawer on small ones.
 */
function toggleSidebar(open) {
    const sidebar = document.querySelector('#sidebar');
    const opener = document.querySelector('[data-sidebar-toggle][aria-expanded]');

    sidebar.toggleAttribute('data-open', open);
    document.querySelector('[data-sidebar-scrim]').toggleAttribute('data-open', open);
    opener.setAttribute('aria-expanded', String(open));
    (open ? sidebar.querySelector('[data-sidebar-toggle]') : opener).focus();
}

const sidebarIsOpen = () => document.querySelector('#sidebar')?.hasAttribute('data-open');

document.addEventListener('click', (event) => {
    if (event.target.closest('[data-sidebar-toggle]')) {
        toggleSidebar(!sidebarIsOpen());
    } else if (event.target.matches('[data-sidebar-scrim]')) {
        toggleSidebar(false);
    }
});

/** The groups closed in the sidebar are remembered, and closed again by the script beside them. */
document.addEventListener('click', (event) => {
    if (event.target.closest('[data-nav-group] > summary')) {
        // The group opens or closes once this event is over.
        setTimeout(() => {
            const closed = [...document.querySelectorAll('[data-nav-group]:not([open])')];

            localStorage.setItem('closed-groups', JSON.stringify(closed.map((group) => group.dataset.navGroup)));
        });
    }
});

document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && sidebarIsOpen()) {
        toggleSidebar(false);
    }
});

/**
 * Values, written the way Unit::format() in src/support/units.rs writes them.
 */
function formatNumber(value, decimals) {
    return value.toLocaleString('fr-FR', { maximumFractionDigits: decimals });
}

function formatBytes(value) {
    const units = ['o', 'Ko', 'Mo', 'Go', 'To', 'Po'];
    let bytes = Math.max(0, value);
    let unit = 0;

    while (bytes >= 1024 && unit < units.length - 1) {
        bytes /= 1024;
        unit++;
    }

    const decimals = unit >= 3 && bytes < 100 ? 1 : 0;

    return `${bytes.toLocaleString('fr-FR', { minimumFractionDigits: decimals, maximumFractionDigits: decimals })} ${units[unit]}`;
}

function formatDuration(seconds) {
    const days = Math.floor(seconds / 86400);
    const hours = Math.floor((seconds % 86400) / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);

    if (days > 0) {
        return `${days} j ${hours} h`;
    }

    return hours > 0 ? `${hours} h ${minutes} min` : `${minutes} min`;
}

const formatUnit = {
    count: (value) => formatNumber(value, Math.abs(value) < 100 ? 2 : 0),
    percent: (value) => `${formatNumber(value, Math.abs(value) < 10 ? 1 : 0)} %`,
    bytes: formatBytes,
    bytes_per_second: (value) => `${formatBytes(value)}/s`,
    per_second: (value) => `${formatNumber(value, Math.abs(value) < 10 ? 1 : 0)} /s`,
    milliseconds: (value) => `${formatNumber(value, 0)} ms`,
    seconds: (value) => `${formatNumber(value, 1)} s`,
    duration: formatDuration,
    days: (value) => `${formatNumber(value, 0)} j`,
    celsius: (value) => `${formatNumber(value, 0)} °C`,
    state: (value) => (value >= 1 ? 'oui' : 'non'),
};

/**
 * Charts: read every line under the pointer. Listening on the document keeps
 * this working after htmx replaces a chart.
 */
const DAY = 86400;
const chartTimes = {
    hour: new Intl.DateTimeFormat('fr-FR', { hour: '2-digit', minute: '2-digit' }),
    day: new Intl.DateTimeFormat('fr-FR', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }),
    month: new Intl.DateTimeFormat('fr-FR', { day: 'numeric', month: 'long', year: 'numeric' }),
};
const chartData = new WeakMap();

function readChart(chart) {
    if (!chartData.has(chart)) {
        chartData.set(chart, JSON.parse(chart.dataset.chart));
    }

    return chartData.get(chart);
}

function closestPoint(points, time) {
    let low = 0;
    let high = points.length - 1;

    while (low < high) {
        const middle = (low + high) >> 1;

        if (points[middle][0] < time) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }

    return low > 0 && time - points[low - 1][0] < points[low][0] - time ? points[low - 1] : points[low];
}

function hideCharts() {
    document.querySelectorAll('[data-chart-cursor], [data-chart-tip]').forEach((mark) => (mark.style.display = 'none'));
}

document.addEventListener('pointermove', (event) => {
    const chart = event.target.closest?.('[data-chart]');

    hideCharts();

    if (!chart) {
        return;
    }

    const { unit, start, duration, gap, lines } = readChart(chart);
    const box = chart.getBoundingClientRect();
    const pointed = Math.min(1, Math.max(0, (event.clientX - box.left) / box.width)) * duration;
    const readings = lines
        .map(({ label, points }) => ({ label, point: closestPoint(points, pointed) }))
        .filter(({ point }) => Math.abs(point[0] - pointed) <= gap);

    if (readings.length === 0) {
        return;
    }

    const time = readings[0].point[0];
    const left = Math.min(100, Math.max(0, (time / duration) * 100));
    const tip = chart.querySelector('[data-chart-tip]');
    const format = duration <= DAY ? chartTimes.hour : duration <= 31 * DAY ? chartTimes.day : chartTimes.month;
    const heading = document.createElement('p');

    heading.className = 'text-ink-3';
    heading.textContent = format.format((start + time) * 1000);

    tip.replaceChildren(
        heading,
        ...readings.map(({ label, point }) => {
            const row = document.createElement('p');
            const value = document.createElement('span');

            row.className = 'flex justify-between gap-4';
            value.className = 'font-medium';
            value.textContent = formatUnit[unit](point[1]);

            if (lines.length > 1) {
                const name = document.createElement('span');

                name.className = 'max-w-40 truncate';
                name.textContent = label;
                row.append(name);
            }

            row.append(value);

            return row;
        }),
    );

    tip.style.display = 'block';
    tip.style.left = `${left}%`;
    // Leaning towards the middle keeps it inside the chart at both ends.
    tip.style.transform = `translate(-${left}%, -100%)`;

    // The same moment is marked on the neighbouring charts, to tell what happened together.
    (chart.closest('[data-chart-group]') ?? chart).querySelectorAll('[data-chart-cursor]').forEach((cursor) => {
        cursor.style.display = 'block';
        cursor.style.left = `${left}%`;
    });
});

/**
 * Small form behaviours.
 */
document.addEventListener('change', (event) => {
    if (event.target.matches('[data-submit-on-change]')) {
        event.target.form.requestSubmit();
    }
});

document.addEventListener('input', (event) => {
    if (!event.target.matches('[data-filter-input]')) {
        return;
    }

    const words = event.target.value.toLowerCase().split(/\s+/).filter(Boolean);

    event.target
        .closest('[data-filter-list]')
        .querySelectorAll('[data-filter-item]')
        .forEach((item) => {
            const text = item.textContent.toLowerCase();

            item.hidden = !words.every((word) => text.includes(word));
        });
});

/**
 * The search that goes to any page or server.
 */
function setUpPalette(palette) {
    const input = palette.querySelector('[data-filter-input]');
    const empty = palette.querySelector('[data-palette-empty]');
    const matches = () => [...palette.querySelectorAll('[data-filter-item]:not([hidden])')];
    const activate = (item) => {
        palette.querySelector('[data-active]')?.removeAttribute('data-active');
        item?.setAttribute('data-active', '');
        item?.scrollIntoView({ block: 'nearest' });
    };
    const open = () => {
        if (palette.open) {
            return;
        }

        input.value = '';
        input.dispatchEvent(new Event('input', { bubbles: true }));
        palette.showModal();
    };

    // On the document, after the filter above has hidden what does not match.
    document.addEventListener('input', (event) => {
        if (event.target === input) {
            const items = matches();

            activate(items[0]);
            empty.hidden = items.length > 0;
        }
    });

    input.addEventListener('keydown', (event) => {
        const items = matches();
        const active = items.findIndex((item) => item.hasAttribute('data-active'));

        if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
            event.preventDefault();
            activate(items[(active + (event.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length]);
        } else if (event.key === 'Enter') {
            event.preventDefault();
            items[active]?.click();
        }
    });

    palette.addEventListener('pointermove', (event) => {
        const item = event.target.closest('[data-filter-item]');

        if (item && !item.hasAttribute('data-active')) {
            activate(item);
        }
    });

    palette.addEventListener('click', (event) => {
        if (event.target === palette) {
            palette.close();
        }
    });

    document.querySelectorAll('[data-palette-open]').forEach((button) => button.addEventListener('click', open));
    document.addEventListener('keydown', (event) => {
        if (event.key.toLowerCase() === 'k' && (event.ctrlKey || event.metaKey) && !event.altKey && !event.shiftKey) {
            event.preventDefault();
            open();
        }
    });
}

document.querySelectorAll('[data-palette]').forEach(setUpPalette);

/**
 * The menus where several servers are ticked, see `ui.scope_picker`. The hidden field holds what is sent.
 */
function placeScopeMenu(menu) {
    const button = document.querySelector(`[popovertarget="${menu.id}"]`).getBoundingClientRect();
    const margin = 8;
    const width = Math.min(Math.max(button.width, 288), innerWidth - 2 * margin);
    const below = innerHeight - button.bottom - 2 * margin;
    const above = button.top - 2 * margin;
    const opensUp = below < 240 && above > below;

    menu.style.width = `${width}px`;
    menu.style.maxHeight = `${Math.min(384, opensUp ? above : below)}px`;
    menu.style.left = `${Math.max(margin, Math.min(button.left, innerWidth - width - margin))}px`;
    menu.style.top = opensUp ? 'auto' : `${button.bottom + 4}px`;
    menu.style.bottom = opensUp ? `${innerHeight - button.top + 4}px` : 'auto';
}

const placeOpenScopeMenu = (event) => {
    const menu = document.querySelector('.scope-menu:popover-open');

    if (menu && !menu.contains(event.target)) {
        placeScopeMenu(menu);
    }
};

window.addEventListener('resize', placeOpenScopeMenu);
document.addEventListener('scroll', placeOpenScopeMenu, { capture: true, passive: true });

document.addEventListener(
    'toggle',
    ({ target: menu, newState }) => {
        const picker = menu.matches?.('.scope-menu') && menu.closest('[data-scope-picker]');

        if (!picker) {
            return;
        }

        const field = picker.querySelector('input[type=hidden]');

        if (newState === 'open') {
            picker.dataset.before = field.value;
            placeScopeMenu(menu);
            menu.querySelector('input').focus();
        } else if ('submits' in picker.dataset && field.value !== picker.dataset.before) {
            field.form.requestSubmit();
        }
    },
    true,
);

document.addEventListener('change', ({ target }) => {
    const picker = target.matches('.scope-menu input[type=checkbox]') && target.closest('[data-scope-picker]');

    if (!picker) {
        return;
    }

    const boxes = [...picker.querySelectorAll('input[type=checkbox]')];

    // "Every server" goes alone.
    if (target.checked) {
        boxes
            .filter((box) => box !== target && (target.matches('[data-exclusive]') || box.matches('[data-exclusive]')))
            .forEach((box) => (box.checked = false));
    }

    const ticked = boxes.filter((box) => box.checked);
    const names = ticked.map((box) => box.closest('label').textContent.trim());
    const others = names.length - 2;

    picker.querySelector('input[type=hidden]').value = ticked.map((box) => box.value).join(',');
    picker.querySelector('[data-scope-summary]').textContent =
        names.length === 0
            ? 'Choisis des serveurs'
            : names.slice(0, 2).join(', ') + (others > 0 ? ` et ${others} autre${others > 1 ? 's' : ''}` : '');
});

document.addEventListener('input', ({ target }) => {
    if (!target.matches('[data-scope-search]')) {
        return;
    }

    const plain = (text) => text.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();
    const wanted = plain(target.value.trim());
    const menu = target.closest('.scope-menu');
    let found = 0;

    menu.querySelectorAll('label').forEach((label) => {
        label.hidden = !plain(label.textContent).includes(wanted);
        found += label.hidden ? 0 : 1;
    });
    menu.querySelectorAll('[data-scope-section]').forEach((section) => {
        section.hidden = !section.querySelector('label:not([hidden])');
    });
    menu.querySelector('[data-scope-nothing]').hidden = found > 0;
});

// Enter would send the form around the menu.
document.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && event.target.matches?.('.scope-menu input')) {
        event.preventDefault();
    }
});

document.querySelectorAll('[data-toggles]').forEach((control) => {
    const update = () => {
        if (control.type === 'radio' && !control.checked) return;

        document.querySelectorAll(control.dataset.toggles).forEach((target) => {
            const shownWhen = (target.dataset.when ?? control.dataset.togglesWhen).split(' ');

            target.hidden = !shownWhen.includes(control.value);
            // The hidden fields of a disabled group are neither required nor sent.
            if (target.matches('fieldset')) target.disabled = target.hidden;
        });
    };

    control.addEventListener('change', update);
    update();
});

// Ticks every box of a group, or none when they all are.
document.querySelectorAll('[data-tick-group]').forEach((group) => {
    const button = group.querySelector('[data-tick-all]');
    const boxes = [...group.querySelectorAll('input[type=checkbox]:not(:disabled)')];
    const count = group.querySelector('[data-tick-count]');
    const every = group.querySelectorAll('input[type=checkbox]');
    const areAllTicked = () => boxes.every((box) => box.checked);
    const showCount = () => {
        const ticked = [...every].filter((box) => box.checked).length;

        if (count) count.textContent = `${ticked} sur ${every.length} ${count.dataset.tickCount}`;
    };
    const update = () => {
        const verb = areAllTicked() ? 'Tout décocher' : 'Tout cocher';

        button.textContent = verb;
        button.setAttribute('aria-label', button.getAttribute('aria-label').replace(/^[^:]+/, `${verb} `));
        showCount();
    };

    button.hidden = boxes.length === 0;
    button.addEventListener('click', () => {
        const checked = !areAllTicked();

        boxes.forEach((box) => (box.checked = checked));
        update();
    });
    group.addEventListener('change', update);
    if (boxes.length > 0) update();
    else showCount();
});

document.querySelectorAll('[data-terminal]').forEach(setUpTerminal);
document.querySelectorAll('[data-fleet]').forEach(setUpFleet);
