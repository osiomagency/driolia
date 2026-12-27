import { createDataFrame, DataSourceApi } from '@grafana/data';
import type {
    DataFrame,
    DataQueryRequest,
    DataQueryResponse,
    DataSourceInstanceSettings,
    FieldType,
    TestDataSourceResponse,
} from '@grafana/data';
import { getBackendSrv } from '@grafana/runtime';
import { lastValueFrom } from 'rxjs';

import { PanelApi } from './api.ts';
import type { Parameters } from './api.ts';
import { describeToken, explain } from './errors.ts';
import type { PlainFrame } from './frames.ts';
import { expandWith } from './options.ts';
import { run } from './queries.ts';
import { DEFAULT_QUERY } from './types.ts';
import type { PanelOptions, PanelQuery } from './types.ts';
import { PanelVariables } from './variables.tsx';

export class PanelDataSource extends DataSourceApi<PanelQuery, PanelOptions> {
    readonly api: PanelApi;

    constructor(settings: DataSourceInstanceSettings<PanelOptions>) {
        super(settings);
        this.api = new PanelApi((path, parameters) => get(`${settings.url}/api/v1${path}`, parameters));
        this.variables = new PanelVariables(this.api);
    }

    getDefaultQuery(): Partial<PanelQuery> {
        return DEFAULT_QUERY;
    }

    async query(request: DataQueryRequest<PanelQuery>): Promise<DataQueryResponse> {
        const period = {
            from: request.range.from.toISOString(),
            to: request.range.to.toISOString(),
            points: request.maxDataPoints ?? Infinity,
        };
        const answers = await Promise.all(
            request.targets
                .filter((query) => !query.hide)
                .map(async (query) => {
                    try {
                        const { frames, warning } = await run(this.api, query, period, expandWith(request.scopedVars));

                        return { data: frames.map((frame) => toFrame(frame, query.refId, warning)) };
                    } catch (error) {
                        return { data: [], error: { refId: query.refId, message: explain(error) } };
                    }
                })
        );
        const errors = answers.flatMap(({ error }) => error ?? []);

        return { data: answers.flatMap(({ data }) => data), ...(errors.length > 0 && { errors, error: errors[0] }) };
    }

    async testDatasource(): Promise<TestDataSourceResponse> {
        try {
            return describeToken(await this.api.me());
        } catch (error) {
            return { status: 'error', message: explain(error) };
        }
    }
}

/** The token is added on the way by Grafana's server: see the routes of plugin.json. */
async function get(url: string, parameters: Parameters): Promise<unknown> {
    const response = await lastValueFrom(
        getBackendSrv().fetch({ url, params: parameters, showErrorAlert: false, showSuccessAlert: false })
    );

    return response.data;
}

function toFrame({ name, isTable, fields }: PlainFrame, refId: string, warning?: string): DataFrame {
    return createDataFrame({
        name,
        refId,
        fields: fields.map((field) => ({ ...field, type: field.type as FieldType })),
        meta: {
            ...(isTable && { preferredVisualisationType: 'table' }),
            ...(warning && { notices: [{ severity: 'warning', text: warning }] }),
        },
    });
}
