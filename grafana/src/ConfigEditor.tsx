import type { DataSourcePluginOptionsEditorProps } from '@grafana/data';
import { Field, Input, SecretInput } from '@grafana/ui';
import React from 'react';

import { panelAddress } from './errors.ts';
import type { PanelOptions, PanelSecrets } from './types.ts';

type Props = DataSourcePluginOptionsEditorProps<PanelOptions, PanelSecrets>;

const WIDTH = 60;

export function ConfigEditor({ options, onOptionsChange }: Props) {
    const { url, secureJsonData, secureJsonFields } = options;

    const changeToken = (token: string) =>
        onOptionsChange({
            ...options,
            secureJsonData: { token },
            secureJsonFields: { ...secureJsonFields, token: false },
        });

    return (
        <>
            <Field
                label="Adresse du panel"
                description="Celle que tu ouvres dans ton navigateur, si le serveur de Grafana peut la joindre aussi."
                required
            >
                <Input
                    id="driolia-url"
                    type="url"
                    width={WIDTH}
                    value={url}
                    placeholder="https://panel.exemple.fr"
                    onChange={(event) => onOptionsChange({ ...options, url: event.currentTarget.value })}
                    onBlur={() => onOptionsChange({ ...options, url: panelAddress(url) })}
                />
            </Field>
            <Field
                label="Jeton"
                description="Crée-le sur la page API du panel, avec l'accès « État des serveurs seulement ». Grafana le garde chiffré et ne le montre à personne."
                required
            >
                <SecretInput
                    id="driolia-token"
                    width={WIDTH}
                    isConfigured={Boolean(secureJsonFields?.token)}
                    value={secureJsonData?.token ?? ''}
                    placeholder="driolia_…"
                    onReset={() => changeToken('')}
                    onChange={(event) => changeToken(event.currentTarget.value.trim())}
                />
            </Field>
        </>
    );
}
