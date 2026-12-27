import type { QueryEditorProps } from '@grafana/data';
import { Combobox, InlineField, InlineFieldRow, InlineSwitch, MultiCombobox, RadioButtonGroup } from '@grafana/ui';
import React from 'react';

import type { PanelDataSource } from './datasource.ts';
import { useOptions } from './options.ts';
import { DEFAULT_QUERY } from './types.ts';
import type { PanelOptions, PanelQuery, QueryType, Statistic } from './types.ts';

const TYPES: Array<{ value: QueryType; label: string; description: string }> = [
    { value: 'servers', label: 'Historique des serveurs', description: 'Des courbes, sur la période du tableau de bord' },
    { value: 'monitors', label: 'Historique des sondes', description: 'Des courbes, sur la période du tableau de bord' },
    { value: 'state', label: 'État actuel des serveurs', description: 'Un tableau, une ligne par serveur' },
    { value: 'problems', label: 'Problèmes', description: 'Un tableau, les plus récents en premier' },
];

const STATISTICS: Array<{ value: Statistic; label: string }> = [
    { value: 'average', label: 'Moyenne' },
    { value: 'lowest', label: 'Minimum' },
    { value: 'highest', label: 'Maximum' },
];

const PROBLEMS = [
    { value: 'open' as const, label: 'En cours' },
    { value: 'period' as const, label: 'Toute la période' },
];

const MONITOR_GROUP = 'Sondes';
const LABEL_WIDTH = 14;

type Props = QueryEditorProps<PanelDataSource, PanelQuery, PanelOptions>;

export function QueryEditor({ datasource, query, onChange, onRunQuery }: Props) {
    const { api } = datasource;
    const type = query.queryType ?? DEFAULT_QUERY.queryType;
    const isOfMonitors = type === 'monitors';
    const servers = useOptions(async () => toOptions((await api.servers()).items), [api]);
    const monitors = useOptions(async () => toOptions((await api.monitors()).items), [api]);
    const metrics = useOptions(
        async () =>
            (await api.metrics())
                .filter(({ group }) => (group === MONITOR_GROUP) === isOfMonitors)
                .map(({ key, label, group }) => ({ value: key, label, group })),
        [api, isOfMonitors]
    );

    const update = (changes: Partial<PanelQuery>) => {
        onChange({ ...query, ...changes });
        onRunQuery();
    };

    const changeType = (queryType: QueryType) => {
        const metrics = { servers: ['cpu.usage'], monitors: ['probe.latency'], state: [], problems: [] }[queryType];

        update({ queryType, metrics });
    };

    return (
        <>
            <InlineField label="Données" labelWidth={LABEL_WIDTH}>
                <Combobox
                    id={`driolia-type-${query.refId}`}
                    width={34}
                    options={TYPES}
                    value={type}
                    onChange={({ value }) => changeType(value)}
                />
            </InlineField>

            {isOfMonitors ? (
                <InlineField label="Sondes" labelWidth={LABEL_WIDTH} grow>
                    <MultiCombobox
                        id={`driolia-monitors-${query.refId}`}
                        options={monitors}
                        value={query.monitors ?? []}
                        placeholder="Toutes"
                        createCustomValue
                        onChange={(chosen) => update({ monitors: chosen.map(({ value }) => value) })}
                    />
                </InlineField>
            ) : (
                <InlineField label="Serveurs" labelWidth={LABEL_WIDTH} grow>
                    <MultiCombobox
                        id={`driolia-servers-${query.refId}`}
                        options={servers}
                        value={query.servers ?? []}
                        placeholder="Tous"
                        createCustomValue
                        onChange={(chosen) => update({ servers: chosen.map(({ value }) => value) })}
                    />
                </InlineField>
            )}

            {type !== 'problems' && (
                <InlineField
                    label="Métriques"
                    labelWidth={LABEL_WIDTH}
                    grow
                    tooltip="Une métrique couvre tous les disques ou toutes les interfaces. Pour un seul, écris par exemple disk.used_percent[/data]."
                >
                    <MultiCombobox
                        id={`driolia-metrics-${query.refId}`}
                        options={metrics}
                        value={query.metrics ?? []}
                        placeholder={type === 'state' ? 'Processeur, mémoire et disque' : 'Choisis une métrique'}
                        createCustomValue
                        onChange={(chosen) => update({ metrics: chosen.map(({ value }) => value) })}
                    />
                </InlineField>
            )}

            {(type === 'servers' || isOfMonitors) && (
                <InlineField
                    label="Statistique"
                    labelWidth={LABEL_WIDTH}
                    tooltip="Sur une longue période, chaque point résume plusieurs relevés."
                >
                    <RadioButtonGroup
                        options={STATISTICS}
                        value={query.statistic ?? DEFAULT_QUERY.statistic}
                        onChange={(statistic) => update({ statistic })}
                    />
                </InlineField>
            )}

            {type === 'problems' && (
                <InlineFieldRow>
                    <InlineField label="Problèmes" labelWidth={LABEL_WIDTH}>
                        <RadioButtonGroup
                            options={PROBLEMS}
                            value={query.problems ?? 'open'}
                            onChange={(problems) => update({ problems })}
                        />
                    </InlineField>
                    <InlineField label="Avec ceux des sondes">
                        <InlineSwitch
                            id={`driolia-with-monitors-${query.refId}`}
                            value={query.withMonitors !== false}
                            onChange={(event) => update({ withMonitors: event.currentTarget.checked })}
                        />
                    </InlineField>
                </InlineFieldRow>
            )}
        </>
    );
}

function toOptions(items: Array<{ id: number; name: string }>) {
    return items.map(({ id, name }) => ({ value: String(id), label: name }));
}
