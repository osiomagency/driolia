import assert from 'node:assert/strict';
import { test } from 'node:test';

import { describeToken, explain, NOT_THE_PANEL, panelAddress } from './errors.ts';

test('each failure says what to do about it', () => {
    // What Grafana's proxy gives back for a 401, as a text and not as JSON.
    assert.match(explain({ status: 400, data: 'Authentication to data source failed' }), /jeton est refusé/);
    assert.match(explain({ status: 403, data: { message: 'Invalid scope provided.' } }), /n'ouvre pas l'état des serveurs/);
    assert.match(
        explain({ status: 403, data: { message: "Ce compte n'est plus autorisé à utiliser le panel." } }),
        /Ce compte n'est plus autorisé/
    );
    assert.match(explain({ status: 502 }), /joindre le panel/);
    assert.match(explain({ status: 429 }), /Trop de demandes/);
    assert.equal(explain({ status: 404 }), NOT_THE_PANEL);
    assert.equal(
        explain({ status: 422, data: { message: 'Non valide', errors: { from: ['Le début doit être avant la fin.'] } } }),
        'from : Le début doit être avant la fin.'
    );
    assert.equal(explain(new Error('Variable vide')), 'Variable vide');
    assert.equal(explain(undefined), 'Le panel a répondu par une erreur.');
});

test('the settings page recognises the panel and its token', () => {
    const token = { name: 'Grafana', scopes: ['state'], expires_at: null };

    assert.deepEqual(describeToken({ token }), {
        status: 'success',
        message: 'Le panel répond avec le jeton « Grafana ».',
    });
    assert.match(describeToken({ token: { ...token, scopes: ['state', 'full'] } }).message, /suffit ici/);
    assert.match(describeToken({ token: { ...token, expires_at: '2027-12-27T10:00:00Z' } }).message, /27\/12\/2027/);

    for (const answer of [null, {}, '<html>'] as Array<Parameters<typeof describeToken>[0]>) {
        assert.deepEqual(describeToken(answer), { status: 'error', message: NOT_THE_PANEL });
    }
});

test('the address of the API becomes that of the panel', () => {
    for (const address of ['https://a.fr', ' https://a.fr/ ', 'https://a.fr/api/v1', 'https://a.fr/api/v1/']) {
        assert.equal(panelAddress(address), 'https://a.fr');
    }

    assert.equal(panelAddress('https://a.fr/panel/'), 'https://a.fr/panel');
});
