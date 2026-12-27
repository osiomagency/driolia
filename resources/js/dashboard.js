/**
 * The dashboards: panels that are dragged and resized, a period picked on a chart, and the full screen.
 */
const COLUMNS = 12;
const MIN_SIZE = 2;
const MAX_HEIGHT = 12;

const overlaps = (one, other) =>
    one.x < other.x + other.width && other.x < one.x + one.width && one.y < other.y + other.height && other.y < one.y + one.height;

/**
 * No panel over another, and no gap above one that could move up, like arrange() in src/support/grid.rs.
 * On the same row, the one that is held goes first.
 */
function arrange(cells, heldId) {
    const placed = [];
    const isFree = (cell) => !placed.some((other) => overlaps(cell, other));

    [...cells]
        .sort((one, other) => one.y - other.y || (other.id === heldId) - (one.id === heldId) || one.x - other.x)
        .forEach((cell) => {
            const next = { ...cell };

            while (next.y > 0 && isFree({ ...next, y: next.y - 1 })) next.y--;
            while (!isFree(next)) next.y++;

            placed.push(next);
        });

    return placed;
}

function setUpLayout(grid) {
    const status = document.querySelector('[data-layout-status]');
    const panels = new Map([...grid.querySelectorAll('[data-panel]')].map((panel) => [Number(panel.dataset.panel), panel]));
    const isStill = window.matchMedia('(prefers-reduced-motion: reduce)');
    const placeholder = document.createElement('div');
    let cells = [...panels].map(([id, panel]) => {
        const read = (name) => Number(panel.style.getPropertyValue(name));

        return { id, x: read('--x'), y: read('--y'), width: read('--w'), height: read('--h') };
    });
    let saved = cells;
    let saving = Promise.resolve();
    let saveTimer;

    placeholder.className = 'dashboard-panel rounded-panel border-2 border-dashed border-accent bg-accent-soft';

    const cellOf = (id) => cells.find((cell) => cell.id === id);
    const place = (element, cell) => {
        element.style.setProperty('--x', cell.x);
        element.style.setProperty('--y', cell.y);
        element.style.setProperty('--w', cell.width);
        element.style.setProperty('--h', cell.height);
    };

    /** Puts every panel in its place, the held one apart. The others glide there. */
    const show = (heldId) => {
        const before = new Map([...panels].map(([id, panel]) => [id, panel.getBoundingClientRect()]));

        cells.forEach((cell) => cell.id !== heldId && place(panels.get(cell.id), cell));

        if (isStill.matches) return;

        panels.forEach((panel, id) => {
            const from = before.get(id);
            const to = panel.getBoundingClientRect();

            if (id !== heldId && (from.left !== to.left || from.top !== to.top)) {
                panel.animate([{ transform: `translate(${from.left - to.left}px, ${from.top - to.top}px)` }, { transform: 'none' }], {
                    duration: 160,
                    easing: 'cubic-bezier(0.2, 0.7, 0.2, 1)',
                });
            }
        });
    };

    const save = () => {
        const wanted = cells;

        if (JSON.stringify(wanted) === JSON.stringify(saved)) return;

        // One after the other, so that the last one sent is the last one kept.
        saving = saving.then(async () => {
            const response = await fetch(grid.dataset.layoutUrl, {
                method: 'PUT',
                headers: {
                    'Content-Type': 'application/json',
                    Accept: 'application/json',
                    'X-CSRF-TOKEN': document.querySelector('meta[name="csrf-token"]').content,
                },
                body: JSON.stringify(wanted),
            }).catch(() => null);

            if (response?.ok) {
                saved = wanted;
                status.textContent = 'Disposition enregistrée.';

                return;
            }

            cells = saved;
            show();
            status.textContent = '';
            window.alert("La disposition n'a pas été enregistrée. Recharge la page, puis recommence.");
        });
    };

    /** The size of a column and of a row, gaps included. */
    const measure = () => {
        const style = getComputedStyle(grid);

        return {
            column: (grid.clientWidth + parseFloat(style.columnGap)) / COLUMNS,
            row: parseFloat(style.gridAutoRows) + parseFloat(style.rowGap),
        };
    };

    const hold = (event, mode) => {
        const panel = event.target.closest('[data-panel]');

        // On a small screen, panels have no place of their own to be moved to.
        if (!panel || event.button !== 0 || getComputedStyle(grid).gridTemplateColumns.split(' ').length !== COLUMNS) return;

        event.preventDefault();

        const id = Number(panel.dataset.panel);
        const start = { ...cellOf(id), left: event.pageX, top: event.pageY };
        const initial = cells;
        const { column, row } = measure();
        const isMove = mode === 'move';
        let pointer = { x: event.clientX, y: event.clientY };
        let frame;

        const update = () => {
            const shiftX = pointer.x + window.scrollX - start.left;
            const shiftY = pointer.y + window.scrollY - start.top;
            const columns = Math.round(shiftX / column);
            const rows = Math.round(shiftY / row);
            const wanted = isMove
                ? {
                      ...initial.find((cell) => cell.id === id),
                      x: Math.min(COLUMNS - start.width, Math.max(0, start.x + columns)),
                      y: Math.max(0, start.y + rows),
                  }
                : {
                      ...initial.find((cell) => cell.id === id),
                      width: Math.min(COLUMNS - start.x, Math.max(MIN_SIZE, start.width + columns)),
                      height: Math.min(MAX_HEIGHT, Math.max(MIN_SIZE, start.height + rows)),
                  };
            const next = arrange(
                initial.map((cell) => (cell.id === id ? wanted : cell)),
                id,
            );

            if (isMove) panel.style.transform = `translate(${shiftX}px, ${shiftY}px)`;

            if (JSON.stringify(next) !== JSON.stringify(cells)) {
                cells = next;
                show(isMove ? id : undefined);
                place(placeholder, cellOf(id));
            }
        };

        // The page follows when the pointer reaches its top or its bottom.
        const scroll = () => {
            const edge = 72;
            const speed = pointer.y < edge ? pointer.y - edge : Math.max(0, pointer.y - window.innerHeight + edge);

            if (speed !== 0) {
                window.scrollBy(0, speed / 5);
                update();
            }

            frame = requestAnimationFrame(scroll);
        };

        const move = (moved) => {
            pointer = { x: moved.clientX, y: moved.clientY };
            update();
        };

        const release = (released) => {
            cancelAnimationFrame(frame);
            controller.abort();
            panel.style.transform = '';
            panel.classList.remove('z-20', 'opacity-90', 'shadow-float');
            document.body.classList.remove('select-none');
            placeholder.remove();

            if (released.type !== 'pointerup') cells = initial;

            place(panel, cellOf(id));
            show();
            save();
        };

        const controller = new AbortController();
        const { signal } = controller;

        document.addEventListener('pointermove', move, { signal });
        document.addEventListener('pointerup', release, { signal });
        document.addEventListener('pointercancel', release, { signal });
        document.addEventListener('keydown', (pressed) => pressed.key === 'Escape' && release(pressed), { signal });
        document.body.classList.add('select-none');

        if (isMove) {
            panel.classList.add('z-20', 'opacity-90', 'shadow-float');
            place(placeholder, start);
            grid.append(placeholder);
        }

        frame = requestAnimationFrame(scroll);
    };

    grid.addEventListener('pointerdown', (event) => {
        if (event.target.closest('[data-panel-handle]')) hold(event, 'move');
        if (event.target.closest('[data-panel-resize]')) hold(event, 'resize');
    });

    // The arrows move the panel whose title has the focus, or change its size with Shift.
    grid.addEventListener('keydown', (event) => {
        const handle = event.target.closest('[data-panel-handle]');
        const step = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[event.key];

        if (!handle || !step) return;

        event.preventDefault();

        const id = Number(handle.closest('[data-panel]').dataset.panel);
        const cell = { ...cellOf(id) };
        const [columns, rows] = step;

        if (event.shiftKey) {
            cell.width = Math.min(COLUMNS - cell.x, Math.max(MIN_SIZE, cell.width + columns));
            cell.height = Math.min(MAX_HEIGHT, Math.max(MIN_SIZE, cell.height + rows));
        } else if (columns !== 0) {
            cell.x = Math.min(COLUMNS - cell.width, Math.max(0, cell.x + columns));
        } else {
            // A single row would lead nowhere, since panels climb back: it changes places with its neighbour.
            const neighbours = cells.filter(
                (other) => other.id !== id && other.x < cell.x + cell.width && cell.x < other.x + other.width && (rows > 0 ? other.y > cell.y : other.y < cell.y),
            );

            if (neighbours.length === 0) return;

            cell.y = rows > 0 ? Math.min(...neighbours.map((other) => other.y)) + 1 : Math.max(...neighbours.map((other) => other.y));
        }

        cells = arrange(
            cells.map((other) => (other.id === id ? cell : other)),
            id,
        );
        show();

        const { x, y, width, height } = cellOf(id);

        status.textContent = `Colonne ${x + 1}, ligne ${y + 1}, ${width} colonnes sur ${height} lignes.`;
        clearTimeout(saveTimer);
        saveTimer = setTimeout(save, 600);
    });

    // Leaving right after an arrow was pressed must not lose it.
    window.addEventListener('pagehide', () => {
        clearTimeout(saveTimer);

        if (JSON.stringify(cells) !== JSON.stringify(saved)) {
            fetch(grid.dataset.layoutUrl, {
                method: 'PUT',
                keepalive: true,
                headers: {
                    'Content-Type': 'application/json',
                    Accept: 'application/json',
                    'X-CSRF-TOKEN': document.querySelector('meta[name="csrf-token"]').content,
                },
                body: JSON.stringify(cells),
            }).catch(() => {});
        }
    });
}

document.querySelectorAll('[data-layout-url]').forEach(setUpLayout);

/**
 * Dragging the pointer over a chart opens the page on that part of the period. Listening on the document
 * keeps this working after htmx refreshes the panels.
 */
const MIN_ZOOM_SECONDS = 300;

document.addEventListener('pointerdown', (event) => {
    const chart = event.target.closest?.('[data-zoomable] [data-chart]');

    // With a finger, the same gesture scrolls the page.
    if (!chart || event.button !== 0 || event.pointerType === 'touch') return;

    event.preventDefault();

    const { start, duration } = JSON.parse(chart.dataset.chart);
    const box = chart.getBoundingClientRect();
    const shareAt = (clientX) => Math.min(1, Math.max(0, (clientX - box.left) / box.width));
    const from = shareAt(event.clientX);
    const band = document.createElement('div');
    const controller = new AbortController();
    const { signal } = controller;
    const finish = () => {
        controller.abort();
        band.remove();
    };

    band.className = 'pointer-events-none absolute inset-y-0 border-x border-accent bg-accent/15';

    document.addEventListener(
        'pointermove',
        (moved) => {
            const to = shareAt(moved.clientX);

            band.style.left = `${Math.min(from, to) * 100}%`;
            band.style.width = `${Math.abs(to - from) * 100}%`;
            if (!band.isConnected) chart.append(band);
        },
        { signal },
    );
    document.addEventListener(
        'pointerup',
        (released) => {
            const edges = [from, shareAt(released.clientX)].sort((one, other) => one - other);
            const [first, last] = edges.map((share) => Math.round(start + share * duration));

            finish();

            // A click, or a hand that shook.
            if ((edges[1] - edges[0]) * box.width < 8) return;

            const url = new URL(location.href);

            url.searchParams.set('from', String(first));
            url.searchParams.set('to', String(Math.max(last, first + MIN_ZOOM_SECONDS)));
            location.assign(url);
        },
        { signal },
    );
    document.addEventListener('pointercancel', finish, { signal });
    document.addEventListener('keydown', (pressed) => pressed.key === 'Escape' && finish(), { signal });
});

document.querySelectorAll('[data-fullscreen]').forEach((button) => {
    button.hidden = !document.fullscreenEnabled;
    button.addEventListener('click', () => document.querySelector(button.dataset.fullscreen).requestFullscreen());
});
