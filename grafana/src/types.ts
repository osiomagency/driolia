import type { DataSourceJsonData } from '@grafana/data';
import type { DataQuery } from '@grafana/schema';

export type QueryType = 'servers' | 'monitors' | 'state' | 'problems';

export type Statistic = 'average' | 'lowest' | 'highest';

/** Stands for everything, for a variable whose "custom all value" it is. */
export const EVERYTHING = '*';

export interface PanelQuery extends DataQuery {
    queryType?: QueryType;
    /** Identifiers or variables. All of them when empty. */
    servers?: string[];
    monitors?: string[];
    metrics?: string[];
    statistic?: Statistic;
    /** The problems that are still open, or every problem of the period. */
    problems?: 'open' | 'period';
    /** Whether the problems of the monitors come along with those of the servers. */
    withMonitors?: boolean;
}

export interface PanelVariableQuery extends DataQuery {
    queryType?: 'servers' | 'groups' | 'monitors';
    /** An identifier or a variable, to list only the servers of a group. */
    group?: string;
}

export interface PanelOptions extends DataSourceJsonData {}

export interface PanelSecrets {
    token?: string;
}

export const DEFAULT_STATE_METRICS = ['cpu.usage', 'memory.used_percent', 'disk.used_percent'];

export const DEFAULT_QUERY = {
    queryType: 'servers',
    servers: [],
    metrics: ['cpu.usage'],
    statistic: 'average',
} satisfies Partial<PanelQuery>;
