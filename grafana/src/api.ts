/** Reads the API of the panel, `/api/v1`. */

export interface Metric {
    key: string;
    name: string;
    instance: string | null;
    label: string;
    unit: string;
    group: string;
}

export interface Point {
    time: string;
    average: number;
    lowest: number;
    highest: number;
}

export interface Series extends Metric {
    points: Point[];
}

export interface SourceHistory {
    id: number;
    name: string;
    series: Series[];
}

export interface History {
    step: number;
    gap_seconds: number;
    servers: SourceHistory[];
    monitors: SourceHistory[];
}

export interface Server {
    id: number;
    name: string;
    status: 'pending' | 'online' | 'offline';
    group: { id: number; name: string } | null;
    metrics: Record<string, number>;
    last_error: string | null;
    last_seen_at: string | null;
    maintenance_until: string | null;
}

export interface Group {
    id: number;
    name: string;
}

export interface Monitor {
    id: number;
    name: string;
}

export interface Problem {
    id: number;
    title: string;
    detail: string | null;
    severity: 'info' | 'warning' | 'critical';
    state: 'pending' | 'open' | 'resolved';
    server_id: number | null;
    monitor_id: number | null;
    source: string | null;
    started_at: string;
    resolved_at: string | null;
    duration_seconds: number;
    acknowledged_by: string | null;
    note: string | null;
}

export interface Me {
    token: { name: string; scopes: string[]; expires_at: string | null };
}

export type Parameters = Record<string, string | number | undefined>;

/** Sends a GET request to a path of the API and gives the decoded answer. */
export type Send = (path: string, parameters: Parameters) => Promise<unknown>;

export interface Listing<T> {
    items: T[];
    isComplete: boolean;
}

export interface HistoryRequest {
    servers: number[];
    monitors: number[];
    metrics: string[];
    from: string;
    to: string;
    points: number;
}

/** The limits of the API. */
const MAX_POINTS = 240;
const MAX_SOURCES = 50;
const MAX_METRICS = 20;
const PER_PAGE = 200;

const MAX_PAGES = 10;

/** The panels of a dashboard load together: they share the same lists. */
const LIST_LIFETIME = 10_000;
const CATALOG_LIFETIME = 300_000;

export class PanelApi {
    private readonly send: Send;
    private readonly kept = new Map<string, { until: number; answer: Promise<unknown> }>();

    constructor(send: Send) {
        this.send = send;
    }

    me(): Promise<Partial<Me> | null> {
        return this.send('/me', {}) as Promise<Partial<Me> | null>;
    }

    metrics(): Promise<Metric[]> {
        return this.keep('metrics', CATALOG_LIFETIME, async () => {
            return ((await this.send('/metrics', {})) as { data: Metric[] }).data;
        });
    }

    groups(): Promise<Group[]> {
        return this.keep('groups', LIST_LIFETIME, async () => {
            return ((await this.send('/server-groups', {})) as { data: Group[] }).data;
        });
    }

    servers(): Promise<Listing<Server>> {
        return this.keep('servers', LIST_LIFETIME, () => this.everyPage<Server>('/servers', {}));
    }

    monitors(): Promise<Listing<Monitor>> {
        return this.keep('monitors', LIST_LIFETIME, () => this.everyPage<Monitor>('/monitors', {}));
    }

    problems(filters: { state?: string; since?: string }): Promise<Listing<Problem>> {
        return this.keep(`problems ${filters.state} ${filters.since}`, LIST_LIFETIME, () =>
            this.everyPage<Problem>('/problems', filters)
        );
    }

    async history(request: HistoryRequest): Promise<History> {
        const { servers, monitors, metrics, from, to } = request;
        const points = Math.min(Math.max(Math.floor(request.points), 1), MAX_POINTS);
        const answers = await Promise.all(
            [
                ...chunks(servers, MAX_SOURCES).map((ids) => ({ servers: ids.join(',') })),
                ...chunks(monitors, MAX_SOURCES).map((ids) => ({ monitors: ids.join(',') })),
            ].flatMap((sources) =>
                chunks(metrics, MAX_METRICS).map(
                    (keys) =>
                        this.send('/history', { ...sources, metrics: keys.join(','), from, to, points }) as Promise<History>
                )
            )
        );

        return {
            step: answers[0]?.step ?? 60,
            gap_seconds: answers[0]?.gap_seconds ?? 300,
            servers: answers.flatMap((answer) => answer.servers),
            monitors: answers.flatMap((answer) => answer.monitors),
        };
    }

    private async everyPage<T>(path: string, parameters: Parameters): Promise<Listing<T>> {
        const items: T[] = [];

        for (let page = 1; page <= MAX_PAGES; page++) {
            const answer = (await this.send(path, { ...parameters, per_page: PER_PAGE, page })) as {
                data: T[];
                next_page_url: string | null;
            };

            items.push(...answer.data);

            if (!answer.next_page_url) {
                return { items, isComplete: true };
            }
        }

        return { items, isComplete: false };
    }

    private keep<T>(key: string, lifetime: number, load: () => Promise<T>): Promise<T> {
        const now = Date.now();
        const existing = this.kept.get(key);

        if (existing && existing.until > now) {
            return existing.answer as Promise<T>;
        }

        // The key of the problems holds a date: without this, a dashboard left open would pile them up.
        for (const [other, { until }] of this.kept) {
            if (until <= now) {
                this.kept.delete(other);
            }
        }

        const answer = load();
        this.kept.set(key, { until: now + lifetime, answer });
        answer.catch(() => this.kept.delete(key));

        return answer;
    }
}

function chunks<T>(items: T[], size: number): T[][] {
    return Array.from({ length: Math.ceil(items.length / size) }, (_, index) =>
        items.slice(index * size, (index + 1) * size)
    );
}
