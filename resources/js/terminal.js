import { FitAddon } from '@xterm/addon-fit';
import { Terminal } from '@xterm/xterm';

/** The panel refuses larger messages: MAX_MESSAGE_BYTES in src/services/terminal/mod.rs. */
const MAX_MESSAGE_BYTES = 32 * 1024;
const MAX_PASTED_CHARACTERS = 500_000;
/** The panel stops sending past a certain amount that was not displayed, so it is told well before. */
const DISPLAYED_BATCH = 16 * 1024;

/** The colors a program can ask for, from the tokens of app.css. */
const COLORS = {
    background: 'canvas',
    foreground: 'ink',
    cursor: 'accent',
    cursorAccent: 'canvas',
    selectionBackground: 'line-strong',
    black: 'rail',
    red: 'bad',
    green: 'ok',
    yellow: 'warn',
    blue: 'chart-4',
    magenta: 'chart-2',
    cyan: 'accent',
    white: 'ink-2',
    brightBlack: 'ink-3',
    brightRed: 'bad-fill',
    brightGreen: 'ok-fill',
    brightYellow: 'chart-5',
    brightBlue: 'chart-1',
    brightMagenta: 'chart-3',
    brightCyan: 'mesh-2',
    brightWhite: 'ink',
};

const ARROWS = { up: 'A', down: 'B', right: 'C', left: 'D' };

/** Only a computed color has its light or dark value chosen. */
function readTheme(screen) {
    const probe = document.createElement('span');

    // With reduced motion every change is a very short transition, and a color read at once would still be the former one.
    probe.style.transitionProperty = 'none';
    screen.append(probe);

    const theme = Object.fromEntries(
        Object.entries(COLORS).map(([name, token]) => {
            probe.style.color = `var(--color-${token})`;

            return [name, getComputedStyle(probe).color];
        }),
    );

    probe.remove();

    return theme;
}

async function setUpSession(session) {
    const find = (name) => session.querySelector(`[data-session-${name}]`);
    const [frame, screen, status, message, connectButton, fullButton] = ['window', 'screen', 'status', 'message', 'connect', 'full'].map(find);
    const controlKey = session.querySelector('[data-session-key="control"]');
    const shortcuts = [...session.querySelectorAll('[data-terminal-fill]')];
    const encoder = new TextEncoder();
    const fontFamily = getComputedStyle(screen).getPropertyValue('--font-mono') || 'monospace';

    // The size of a character is measured once, with the font that is there.
    await Promise.race([document.fonts.load(`13px ${fontFamily}`), new Promise((resolve) => setTimeout(resolve, 1500))]).catch(() => {});

    const terminal = new Terminal({
        fontFamily,
        fontSize: 13,
        lineHeight: 1.15,
        scrollback: 5000,
        theme: readTheme(screen),
        minimumContrastRatio: 4.5,
        cursorBlink: !matchMedia('(prefers-reduced-motion: reduce)').matches,
        disableStdin: true,
    });
    const fit = new FitAddon();
    let socket = null;
    let mustReload = false;

    terminal.loadAddon(fit);
    terminal.open(screen);
    terminal.textarea.setAttribute('aria-label', 'Terminal');
    terminal.textarea.setAttribute('aria-describedby', 'session-leave');
    fit.fit();

    const state = () => frame.dataset.state;
    const isOpen = () => state() === 'open';
    const setState = (name, text) => {
        frame.dataset.state = name;
        status.textContent = text;
        terminal.options.disableStdin = name !== 'open';
        shortcuts.forEach((shortcut) => (shortcut.disabled = name !== 'open'));
    };

    const canSend = () => isOpen() && socket.readyState === WebSocket.OPEN;
    const send = (bytes) => {
        for (let start = 0; canSend() && start < bytes.length; start += MAX_MESSAGE_BYTES) {
            socket.send(bytes.subarray(start, start + MAX_MESSAGE_BYTES));
        }
    };
    const type = (text) => send(encoder.encode(text));
    const tell = (content) => {
        if (canSend()) {
            socket.send(JSON.stringify(content));
        }
    };

    const stop = (reason) => {
        const hadFocus = screen.contains(document.activeElement);

        setState(state() === 'connecting' ? 'failed' : 'closed', 'Déconnecté');
        message.textContent = reason;
        holdControl(false);

        if (hadFocus) {
            connectButton.focus();
        }
    };

    /** The browser does not say why a WebSocket was refused. A plain request to the same address does. */
    const explainRefusal = async (url) => {
        try {
            const response = await fetch(url, { headers: { Accept: 'application/json' } });

            if (response.status === 401) {
                mustReload = true;

                return 'Tu n\'es plus connecté au panel.';
            }

            const { message, confirm_url: confirmUrl } = await response.json();

            // The panel wants to know that it is still the same person: it comes back here afterwards.
            if (confirmUrl) {
                location.assign(confirmUrl);
            }

            return message;
        } catch {
            return 'Le panel est injoignable.';
        }
    };

    const connect = () => {
        if (mustReload) {
            location.reload();

            return;
        }

        const url = new URL(session.dataset.url, location.href);

        url.protocol = location.protocol;
        url.host = location.host;
        fit.fit();
        url.search = new URLSearchParams({ columns: terminal.cols, rows: terminal.rows });

        const current = new WebSocket(url.href.replace(/^http/, 'ws'));
        let displayed = 0;
        let toDisplay = 0;
        let reason = null;
        let wasAccepted = false;

        socket = current;
        current.binaryType = 'arraybuffer';
        terminal.reset();
        setState('connecting', 'Connexion…');
        terminal.focus();

        current.addEventListener('open', () => (wasAccepted = true));
        current.addEventListener('message', ({ data }) => {
            if (data instanceof ArrayBuffer) {
                toDisplay += data.byteLength;
                terminal.write(new Uint8Array(data), () => {
                    toDisplay -= data.byteLength;
                    displayed += data.byteLength;

                    if (displayed >= DISPLAYED_BATCH || toDisplay === 0) {
                        tell({ type: 'displayed', bytes: displayed });
                        displayed = 0;
                    }
                });

                return;
            }

            const news = JSON.parse(data);

            if (news.type === 'opened') {
                setState('open', 'Connecté');
                // The window may have changed since the address was made.
                tell({ type: 'resized', columns: terminal.cols, rows: terminal.rows });
            } else if (news.type === 'warned') {
                status.textContent = news.message;
            } else if (news.type === 'closed') {
                reason = news.message;
            }
        });

        current.addEventListener('close', async () => {
            if (socket !== current) {
                return;
            }

            reason ??= wasAccepted ? 'La connexion avec le panel a été coupée.' : await explainRefusal(url);

            // What was received last is displayed before the end is announced.
            terminal.write('', () => socket === current && stop(reason));
        });
    };

    /** For the phones: the key stays down until the next one. */
    const isControlHeld = () => controlKey.getAttribute('aria-pressed') === 'true';
    const holdControl = (isHeld) => controlKey.setAttribute('aria-pressed', String(isHeld));

    terminal.onData((text) => {
        status.textContent = 'Connecté';

        if (isControlHeld() && /^[a-z@[\\\]^_]$/i.test(text)) {
            text = String.fromCharCode(text.toUpperCase().charCodeAt(0) & 0x1f);
        }

        holdControl(false);
        type(text);
    });
    terminal.onBinary((text) => send(Uint8Array.from(text, (character) => character.charCodeAt(0))));
    terminal.onResize(({ cols, rows }) => tell({ type: 'resized', columns: cols, rows }));
    new ResizeObserver(() => requestAnimationFrame(() => fit.fit())).observe(screen);

    session.querySelectorAll('[data-session-key]').forEach((button) => {
        // The keyboard of the phone closes when the terminal loses the focus.
        button.addEventListener('pointerdown', (event) => event.preventDefault());
        button.addEventListener('click', () => {
            const key = button.dataset.sessionKey;

            if (key === 'control') {
                holdControl(!isControlHeld());
            } else if (key in ARROWS) {
                const prefix = isControlHeld() ? '\x1b[1;5' : terminal.modes.applicationCursorKeysMode ? '\x1bO' : '\x1b[';

                terminal.input(prefix + ARROWS[key]);
            } else {
                terminal.input(key === 'tab' ? '\t' : '\x1b');
            }

            terminal.focus();
        });
    });

    shortcuts.forEach((shortcut) => {
        shortcut.addEventListener('click', () => {
            if (terminal.buffer.active.type === 'alternate') {
                status.textContent = 'Quitte d\'abord le programme ouvert.';
            } else {
                // Ctrl+U first: it takes the place of what was being typed.
                terminal.input(`\x15${shortcut.dataset.terminalFill}`);
            }

            terminal.focus();
        });
    });

    const leave = () => {
        setFull(false);
        (shortcuts.find((shortcut) => !shortcut.disabled) ?? connectButton).focus();
    };

    terminal.attachCustomKeyEventHandler((event) => {
        const isControlOnly = event.ctrlKey && !event.altKey && !event.metaKey;
        const key = event.key.toLowerCase();

        if (!isControlOnly) {
            return true;
        }

        if (key === 'enter' && event.shiftKey) {
            if (event.type === 'keydown') {
                event.preventDefault();
                leave();
            }

            return false;
        }

        // Left to the browser, which knows the clipboard. Without a selection, Ctrl+C stops the program as usual.
        if (key === 'v' || (key === 'c' && !event.shiftKey && terminal.hasSelection())) {
            if (key === 'c' && event.type === 'keydown') {
                setTimeout(() => terminal.clearSelection());
            }

            return false;
        }

        if (key === 'c' && event.shiftKey) {
            if (event.type === 'keydown') {
                event.preventDefault();
                document.execCommand('copy');
            }

            return false;
        }

        return true;
    });

    // The shortcuts of the panel, such as the search, listen further up.
    screen.addEventListener('keydown', (event) => event.stopPropagation());

    screen.addEventListener(
        'paste',
        (event) => {
            if (event.clipboardData.getData('text').length > MAX_PASTED_CHARACTERS) {
                event.preventDefault();
                event.stopPropagation();
                status.textContent = 'Texte trop long pour être collé.';
            }
        },
        true,
    );

    scrollWithFinger(terminal, screen);

    /** Not the full screen of the browser: it takes Escape for itself, and vim needs it. */
    const fitToScreen = () => {
        const { height, offsetTop } = window.visualViewport;

        frame.style.height = `${height}px`;
        frame.style.top = `${offsetTop}px`;
    };
    const setFull = (isFull) => {
        frame.toggleAttribute('data-full', isFull);
        fullButton.setAttribute('aria-pressed', String(isFull));
        fullButton.title = isFull ? 'Revenir à la page' : 'Agrandir à toute la fenêtre';
        find('full-label').textContent = isFull ? 'Réduire' : 'Agrandir';
        document.documentElement.style.overflow = isFull ? 'hidden' : '';

        // The keyboard of a phone covers the bottom of the page without making it smaller.
        if (isFull) {
            fitToScreen();
            window.visualViewport.addEventListener('resize', fitToScreen);
            window.visualViewport.addEventListener('scroll', fitToScreen);
        } else {
            window.visualViewport.removeEventListener('resize', fitToScreen);
            window.visualViewport.removeEventListener('scroll', fitToScreen);
            frame.style.height = '';
            frame.style.top = '';
        }
    };

    fullButton.addEventListener('click', () => {
        setFull(!frame.hasAttribute('data-full'));
        terminal.focus();
    });
    connectButton.addEventListener('click', connect);

    // An editor is open: the browser asks before the page is left, by Ctrl+W for example.
    window.addEventListener('beforeunload', (event) => {
        if (isOpen() && terminal.buffer.active.type === 'alternate') {
            event.preventDefault();
        }
    });
    window.addEventListener('pagehide', () => socket.close());

    connect();
    // The last lines are where everything happens.
    frame.scrollIntoView({ block: 'nearest' });
}

/** The history follows the finger. A program that has the whole screen gets a wheel instead. */
function scrollWithFinger(terminal, screen) {
    let lastY = null;
    let remainder = 0;

    screen.addEventListener(
        'touchstart',
        ({ touches }) => {
            lastY = touches.length === 1 ? touches[0].clientY : null;
            remainder = 0;
        },
        { passive: true },
    );
    screen.addEventListener(
        'touchmove',
        ({ target, touches }) => {
            if (lastY === null || touches.length !== 1) {
                return;
            }

            const { clientX, clientY } = touches[0];
            const distance = remainder + (lastY - clientY) / (screen.querySelector('.xterm-screen').clientHeight / terminal.rows);
            const lines = Math.trunc(distance);

            lastY = clientY;
            remainder = distance - lines;

            if (terminal.buffer.active.type === 'normal' && terminal.modes.mouseTrackingMode === 'none') {
                terminal.scrollLines(lines);

                return;
            }

            // xterm.js counts one line per event, however far it goes.
            for (let line = 0; line < Math.abs(lines); line++) {
                target.dispatchEvent(
                    new WheelEvent('wheel', { deltaY: Math.sign(lines), deltaMode: WheelEvent.DOM_DELTA_LINE, clientX, clientY, bubbles: true, cancelable: true }),
                );
            }
        },
        { passive: true },
    );
}

document.querySelectorAll('[data-session]').forEach(setUpSession);
