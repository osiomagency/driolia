/** Turns the answers of the panel into tables that Grafana can draw. Nothing here needs Grafana to run. */

import type { History, Metric, Problem, Series, Server, SourceHistory } from './api.ts';
import type { Statistic } from './types.ts';

export interface PlainField {
    name: string;
    type: 'time' | 'number' | 'string';
    values: Array<string | number | null>;
    labels?: Record<string, string>;
    config: Record<string, unknown>;
}

export interface PlainFrame {
    name?: string;
    isTable?: boolean;
    fields: PlainField[];
}

const UNITS: Record<string, string> = {
    count: 'short',
    percent: 'percent',
    bytes: 'bytes',
    bytes_per_second: 'binBps',
    per_second: 'suffix: /s',
    milliseconds: 'ms',
    seconds: 's',
    duration: 'dtdhms',
    days: 'suffix: j',
    celsius: 'celsius',
    state: 'none',
};

const STATISTICS: Record<Statistic, string> = { average: 'moyenne', lowest: 'minimum', highest: 'maximum' };

/** An average of 0.99 over a period means that the answer was "no" at some point. */
const YES_OR_NO = [
    { type: 'range', options: { from: null, to: 0.999999, result: { text: 'non', index: 0 } } },
    { type: 'range', options: { from: 1, to: null, result: { text: 'oui', index: 1 } } },
];

const STATUSES = {
    online: { text: 'En ligne', color: 'green' },
    offline: { text: 'Hors ligne', color: 'red' },
    pending: { text: 'En attente', color: 'text' },
};

const SEVERITIES = {
    critical: { text: 'Critique', color: 'red' },
    warning: { text: 'Avertissement', color: 'orange' },
    info: { text: 'Information', color: 'blue' },
};

const STATES = {
    open: { text: 'En cours', color: 'red' },
    resolved: { text: 'Résolu', color: 'green' },
    pending: { text: 'En attente', color: 'text' },
};

export function unitConfig(unit: string): Record<string, unknown> {
    return {
        unit: UNITS[unit] ?? 'short',
        ...(unit === 'percent' && { min: 0 }),
        ...(unit === 'state' && { min: 0, max: 1, mappings: YES_OR_NO }),
    };
}

/** One frame for each line, named after what sets it apart from the others. `end` is where the period stops, or now. */
export function historyFrames(history: History, statistic: Statistic, end: number): PlainFrame[] {
    const sources = [...history.servers, ...history.monitors].filter((source) => source.series.length > 0);
    const hasSeveralSources = new Set(sources.map((source) => source.name)).size > 1;
    const hasSeveralMetrics = new Set(sources.flatMap((source) => source.series.map((series) => series.label))).size > 1;

    return sources.flatMap((source) =>
        source.series.map((series) => {
            const { times, values } = withGaps(series, statistic, history, end);
            const name = lineName(source, series, { hasSeveralSources, hasSeveralMetrics });

            return {
                name,
                fields: [
                    { name: 'Heure', type: 'time', values: times, config: {} },
                    {
                        name: 'Valeur',
                        type: 'number',
                        values,
                        labels: {
                            source: source.name,
                            metric: series.label,
                            ...(series.instance !== null && { instance: series.instance }),
                        },
                        config: {
                            ...unitConfig(series.unit),
                            displayNameFromDS: statistic === 'average' ? name : `${name}, ${STATISTICS[statistic]}`,
                        },
                    },
                ],
            };
        })
    );
}

function lineName(
    source: SourceHistory,
    series: Series,
    { hasSeveralSources, hasSeveralMetrics }: { hasSeveralSources: boolean; hasSeveralMetrics: boolean }
): string {
    const parts = [
        hasSeveralSources && source.name,
        (hasSeveralMetrics || !hasSeveralSources) && series.label,
        series.instance,
    ].filter(Boolean);

    return parts.join(' · ');
}

/** Grafana joins neighbouring points whatever separates them, unless there is an empty one in between. */
function withGaps(series: Series, statistic: Statistic, { step, gap_seconds }: History, end: number) {
    const times: number[] = [];
    const values: Array<number | null> = [];
    const interruptBefore = (time: number) => {
        const previous = times.at(-1);

        if (previous !== undefined && time - previous > gap_seconds * 1000) {
            times.push(previous + step * 1000);
            values.push(null);
        }
    };

    for (const point of series.points) {
        const time = Date.parse(point.time);

        interruptBefore(time);
        times.push(time);
        values.push(point[statistic]);
    }

    // Otherwise the last state of a server that went silent would be drawn up to the edge.
    interruptBefore(end);

    return { times, values };
}

/** The servers as they are now, a row for each. */
export function stateFrame(servers: Server[], metrics: Metric[]): PlainFrame {
    return {
        name: 'Serveurs',
        isTable: true,
        fields: [
            text('Serveur', servers, (server) => server.name),
            choice('État', servers, (server) => server.status, STATUSES),
            text('Groupe', servers, (server) => server.group?.name ?? null),
            ...metrics.map((metric): PlainField => ({
                name: metric.label,
                type: 'number',
                // What an unreachable server measured last says nothing about now.
                values: servers.map((server) => (server.status === 'online' ? highest(server, metric.key) : null)),
                config: unitConfig(metric.unit),
            })),
            time('Dernier contact', servers, (server) => server.last_seen_at),
            time('En maintenance jusqu\'à', servers, (server) => server.maintenance_until),
            text('Erreur', servers, (server) => server.last_error),
            text('Identifiant', servers, (server) => String(server.id)),
        ],
    };
}

/** The fullest disk, or the busiest interface, when a server has several. */
function highest(server: Server, metric: string): number | null {
    const values = Object.entries(server.metrics)
        .filter(([key]) => key === metric || key.startsWith(`${metric}[`))
        .map(([, value]) => value);

    return values.length > 0 ? Math.max(...values) : null;
}

export function problemsFrame(problems: Problem[]): PlainFrame {
    return {
        name: 'Problèmes',
        isTable: true,
        fields: [
            time('Début', problems, (problem) => problem.started_at),
            choice('Gravité', problems, (problem) => problem.severity, SEVERITIES),
            text('Source', problems, (problem) => problem.source),
            text('Problème', problems, (problem) => problem.title),
            text('Détail', problems, (problem) => problem.detail),
            choice('État', problems, (problem) => problem.state, STATES),
            {
                name: 'Durée',
                type: 'number',
                values: problems.map((problem) => problem.duration_seconds),
                config: { unit: 'dtdhms' },
            },
            time('Fin', problems, (problem) => problem.resolved_at),
            text('Pris en charge par', problems, (problem) => problem.acknowledged_by),
            text('Note', problems, (problem) => problem.note),
        ],
    };
}

function text<T>(name: string, rows: T[], value: (row: T) => string | null): PlainField {
    return { name, type: 'string', values: rows.map(value), config: {} };
}

function time<T>(name: string, rows: T[], value: (row: T) => string | null): PlainField {
    const values = rows.map(value).map((date) => (date === null ? null : Date.parse(date)));

    return { name, type: 'time', values, config: {} };
}

function choice<T>(
    name: string,
    rows: T[],
    value: (row: T) => string,
    choices: Record<string, { text: string; color: string }>
): PlainField {
    const options = Object.fromEntries(Object.entries(choices).map(([key, choice], index) => [key, { ...choice, index }]));

    return { ...text(name, rows, value), config: { mappings: [{ type: 'value', options }] } };
}
