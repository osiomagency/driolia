import { DataSourcePlugin } from '@grafana/data';

import { ConfigEditor } from './ConfigEditor.tsx';
import { PanelDataSource } from './datasource.ts';
import { QueryEditor } from './QueryEditor.tsx';
import type { PanelOptions, PanelQuery, PanelSecrets } from './types.ts';

export const plugin = new DataSourcePlugin<PanelDataSource, PanelQuery, PanelOptions, PanelSecrets>(PanelDataSource)
    .setConfigEditor(ConfigEditor)
    .setQueryEditor(QueryEditor);
