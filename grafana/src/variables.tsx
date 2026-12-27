import { CustomVariableSupport } from '@grafana/data';
import type { DataQueryRequest, DataQueryResponse, DataSourceApi, MetricFindValue, QueryEditorProps } from '@grafana/data';
import { Combobox, InlineField, InlineFieldRow } from '@grafana/ui';
import React from 'react';
import { from, map } from 'rxjs';
import type { Observable } from 'rxjs';

import type { PanelApi } from './api.ts';
import { explain } from './errors.ts';
import { expandWith, useOptions } from './options.ts';
import { identifiers } from './queries.ts';
import type { PanelOptions, PanelQuery, PanelVariableQuery } from './types.ts';

const KINDS = [
    { value: 'servers' as const, label: 'Serveurs' },
    { value: 'groups' as const, label: 'Groupes de serveurs' },
    { value: 'monitors' as const, label: 'Sondes' },
];

type Source = DataSourceApi<PanelQuery, PanelOptions>;
type EditorProps = QueryEditorProps<Source, PanelQuery, PanelOptions, PanelVariableQuery>;

export class PanelVariables extends CustomVariableSupport<Source, PanelVariableQuery> {
    private readonly api: PanelApi;

    constructor(api: PanelApi) {
        super();
        this.api = api;
    }

    editor = ({ query, onChange }: EditorProps) => <VariableEditor api={this.api} query={query} onChange={onChange} />;

    query(request: DataQueryRequest<PanelVariableQuery>): Observable<DataQueryResponse> {
        return from(this.find(request)).pipe(map((data) => ({ data })));
    }

    private async find({ targets, scopedVars }: DataQueryRequest<PanelVariableQuery>): Promise<MetricFindValue[]> {
        const query = targets[0];
        const { api } = this;

        try {
            switch (query?.queryType) {
                case 'groups':
                    return choices(await api.groups());
                case 'monitors':
                    return choices((await api.monitors()).items);
                default: {
                    const groups = identifiers(query?.group ? [query.group] : [], expandWith(scopedVars));
                    const { items } = await api.servers();

                    return choices(
                        items.filter(({ group }) => groups === null || (group !== null && groups.includes(group.id)))
                    );
                }
            }
        } catch (error) {
            throw new Error(explain(error));
        }
    }
}

function choices(items: Array<{ id: number; name: string }>): MetricFindValue[] {
    return items.map(({ id, name }) => ({ text: name, value: String(id) }));
}

type Props = Pick<EditorProps, 'query' | 'onChange'> & { api: PanelApi };

function VariableEditor({ api, query, onChange }: Props) {
    const groups = useOptions(
        async () => (await api.groups()).map(({ id, name }) => ({ value: String(id), label: name })),
        [api]
    );
    const kind = query.queryType ?? 'servers';

    return (
        <InlineFieldRow>
            <InlineField label="Liste">
                <Combobox
                    id="driolia-variable-kind"
                    width={26}
                    options={KINDS}
                    value={kind}
                    onChange={({ value }) => onChange({ ...query, queryType: value })}
                />
            </InlineField>
            {kind === 'servers' && (
                <InlineField label="Groupe" tooltip="Laisse vide pour tous les serveurs. Une variable convient aussi.">
                    <Combobox
                        id="driolia-variable-group"
                        width={26}
                        options={groups}
                        value={query.group ?? null}
                        placeholder="Tous"
                        isClearable
                        createCustomValue
                        onChange={(option) => onChange({ ...query, group: option?.value })}
                    />
                </InlineField>
            )}
        </InlineFieldRow>
    );
}
