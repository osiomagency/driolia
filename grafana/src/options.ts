import type { ScopedVars } from '@grafana/data';
import { getTemplateSrv } from '@grafana/runtime';
import type { ComboboxOption } from '@grafana/ui';
import { useEffect, useMemo, useState } from 'react';

import type { Expand } from './queries.ts';

/**
 * The variables of the dashboard, then the choices of a list, read once. When the panel does not answer only the
 * variables are left: the query itself says why.
 */
export function useOptions(load: () => Promise<ComboboxOption[]>, dependencies: unknown[]): ComboboxOption[] {
    const [options, setOptions] = useState<ComboboxOption[]>([]);

    useEffect(() => {
        let isCurrent = true;

        load().then(
            (loaded) => isCurrent && setOptions(loaded),
            () => isCurrent && setOptions([])
        );

        return () => {
            isCurrent = false;
        };
    }, dependencies);

    return useMemo(() => [...variables(), ...options], [options]);
}

function variables(): ComboboxOption[] {
    return getTemplateSrv()
        .getVariables()
        .filter(({ type }) => type !== 'datasource')
        .map(({ name }) => ({ value: `$${name}`, label: `$${name}`, group: 'Variables' }));
}

export function expandWith(scopedVars?: ScopedVars): Expand {
    return (value) =>
        getTemplateSrv()
            .replace(value, scopedVars, 'csv')
            .split(',')
            .map((part) => part.trim())
            .filter(Boolean);
}
