/** Says in words why the panel did not answer. */

import type { Me } from './api.ts';

export interface Failure {
    status?: number;
    data?: unknown;
}

export const NOT_THE_PANEL = "Cette adresse répond, mais ce n'est pas celle du panel. Donne son adresse seule, sans « /api/v1 ».";

const REFUSED_TOKEN = 'Le jeton est refusé : il est faux, expiré ou révoqué. Crées-en un autre sur la page API du panel.';

export function explain(failure: unknown): string {
    const { status, data } = (failure ?? {}) as Failure;
    const message = messageOf(data);

    switch (status) {
        // Grafana turns the 401 of a data source into a 400, not to sign its own user out.
        case 400:
        case 401:
            return REFUSED_TOKEN;
        case 403:
            return /scope|abilit/i.test(message) || !message || message === 'Forbidden'
                ? "Ce jeton n'ouvre pas l'état des serveurs. Crées-en un autre avec cet accès sur la page API du panel."
                : `Le panel refuse ce jeton : ${message}`;
        case 404:
            return NOT_THE_PANEL;
        case 422:
            return message || 'Le panel ne comprend pas cette demande.';
        case 429:
            return 'Trop de demandes en une minute. Espace les actualisations de tes tableaux de bord.';
        case 502:
        case 503:
        case 504:
            return "Grafana n'arrive pas à joindre le panel. Vérifie son adresse, et qu'elle s'ouvre depuis le serveur où tourne Grafana.";
        default:
            return message || (failure instanceof Error ? failure.message : 'Le panel a répondu par une erreur.');
    }
}

/** The message of an error, or the first one about a field. */
function messageOf(data: unknown): string {
    if (typeof data !== 'object' || data === null) {
        return '';
    }

    const { message, errors } = data as { message?: unknown; errors?: Record<string, string[]> };
    const [field, messages] = Object.entries(errors ?? {})[0] ?? [];

    if (field && messages?.[0]) {
        return `${field} : ${messages[0]}`;
    }

    return typeof message === 'string' ? message : '';
}

/** What the settings page says once the panel has answered. */
export function describeToken(me: Partial<Me> | null): { status: 'success' | 'error'; message: string } {
    if (!Array.isArray(me?.token?.scopes)) {
        return { status: 'error', message: NOT_THE_PANEL };
    }

    const { name, scopes, expires_at } = me.token;
    const end = expires_at ? ` Il expire le ${new Date(expires_at).toLocaleDateString('fr-FR')}.` : '';
    const advice = scopes.includes('full')
        ? " Il ouvre aussi les commandes et les réglages : un jeton limité à l'état des serveurs suffit ici."
        : '';

    return { status: 'success', message: `Le panel répond avec le jeton « ${name} ».${end}${advice}` };
}

/** The address alone, when the one of the API was pasted. */
export function panelAddress(url: string): string {
    return url.trim().replace(/\/+$/, '').replace(/\/api(\/v1)?$/, '');
}
