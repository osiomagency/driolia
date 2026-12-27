/**
 * Passkeys: carries what the panel asks to the browser, and what the browser signed to the panel.
 *
 * The page gives the addresses: `data-challenge-url` for the question, `data-answer-url` for the answer.
 * [data-passkey-sign-in] and [data-passkey-confirm] are buttons, [data-passkey-register] is a form.
 */
const MESSAGES = {
    unsupported: "Ton navigateur ne connaît pas les clés d'accès. Mets-le à jour, ou connecte-toi autrement.",
    cancelled: "Demande annulée, ou aucune clé d'accès de ce panel sur cet appareil.",
    notCreated: "Demande annulée : aucune clé n'a été créée.",
    known: "Cet appareil a déjà une clé d'accès pour ton compte.",
    unverified: "Cet appareil ne peut pas vérifier que c'est toi. Il faut une empreinte, un visage ou un code PIN.",
    address: "Les clés d'accès ne marchent pas à cette adresse.",
    unreachable: 'Le panel est injoignable.',
    expired: 'Cette page a expiré. Recharge-la, puis réessaie.',
    busy: "Trop d'essais. Attends une minute.",
};

/** The panel forgets what it asked after five minutes. */
const RENEW_AFTER = 4 * 60 * 1000;

const isSupported = () => 'credentials' in navigator && 'PublicKeyCredential' in window;

const toBytes = (text) =>
    Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), (character) => character.charCodeAt(0));

const toText = (buffer) =>
    btoa(String.fromCharCode(...new Uint8Array(buffer)))
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');

class Refusal extends Error {}

async function send(url, body = {}) {
    let response;

    try {
        response = await fetch(url, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Accept: 'application/json',
                'X-CSRF-TOKEN': document.querySelector('meta[name="csrf-token"]').content,
            },
            body: JSON.stringify(body),
        });
    } catch {
        throw new Refusal(MESSAGES.unreachable);
    }

    const answer = await response.json().catch(() => null);

    if (response.ok && answer) {
        return answer;
    }

    // The session is no longer confirmed, or no longer open.
    if (answer?.confirm_url) {
        window.location.assign(answer.confirm_url);
        throw new DOMException('', 'AbortError');
    }

    if (response.status === 419 || response.status === 401) {
        throw new Refusal(MESSAGES.expired);
    }

    if (response.status === 429) {
        throw new Refusal(MESSAGES.busy);
    }

    throw new Refusal(Object.values(answer?.errors ?? {})[0]?.[0] ?? answer?.message ?? MESSAGES.unreachable);
}

const withBytes = (list) => (list ?? []).map((credential) => ({ ...credential, id: toBytes(credential.id) }));

async function askForPasskey(challengeUrl, options = {}) {
    const { publicKey } = await send(challengeUrl);

    options.signal?.throwIfAborted();

    const credential = await navigator.credentials.get({
        ...options,
        publicKey: {
            ...publicKey,
            challenge: toBytes(publicKey.challenge),
            allowCredentials: withBytes(publicKey.allowCredentials),
        },
    });
    const { authenticatorData, clientDataJSON, signature, userHandle } = credential.response;

    return {
        id: credential.id,
        rawId: toText(credential.rawId),
        type: credential.type,
        extensions: {},
        response: {
            authenticatorData: toText(authenticatorData),
            clientDataJSON: toText(clientDataJSON),
            signature: toText(signature),
            userHandle: userHandle?.byteLength ? toText(userHandle) : null,
        },
    };
}

async function makePasskey(challengeUrl) {
    const { publicKey } = await send(challengeUrl);
    const credential = await navigator.credentials.create({
        publicKey: {
            ...publicKey,
            challenge: toBytes(publicKey.challenge),
            user: { ...publicKey.user, id: toBytes(publicKey.user.id) },
            excludeCredentials: withBytes(publicKey.excludeCredentials),
        },
    });

    return {
        id: credential.id,
        rawId: toText(credential.rawId),
        type: credential.type,
        extensions: {},
        response: {
            attestationObject: toText(credential.response.attestationObject),
            clientDataJSON: toText(credential.response.clientDataJSON),
        },
    };
}

/** None when there is nothing to say: something else took over. */
function describe(error, isNew) {
    if (error instanceof Refusal) {
        return error.message;
    }

    switch (error.name) {
        case 'AbortError':
            return null;
        case 'InvalidStateError':
            return MESSAGES.known;
        case 'SecurityError':
            return MESSAGES.address;
        case 'NotSupportedError':
        case 'ConstraintError':
            return MESSAGES.unverified;
        default:
            return isNew ? MESSAGES.notCreated : MESSAGES.cancelled;
    }
}

function show(scope, text) {
    const message = scope.querySelector('[data-passkey-message]');

    message.textContent = text ?? '';
    message.hidden = !text;
}

/** One request at a time: the browser refuses a second one while the first waits in the e-mail field. */
let waiting = null;

async function run(trigger, isNew, work) {
    const scope = trigger.closest('[data-passkey-scope]');
    const button = trigger.matches('form') ? trigger.querySelector('button[type="submit"]') : trigger;

    if (button.disabled) {
        return;
    }

    show(scope, null);

    if (!isSupported()) {
        show(scope, MESSAGES.unsupported);

        return;
    }

    waiting?.abort();
    button.disabled = true;

    try {
        const { redirect } = await work();

        window.location.assign(redirect);
    } catch (error) {
        show(scope, describe(error, isNew));
        button.disabled = false;
        offerInEmailField();
    }
}

/** The passkeys of the panel, among the suggestions of the e-mail field. */
async function offerInEmailField() {
    const button = document.querySelector('[data-passkey-sign-in]');

    if (!button || !isSupported() || !(await PublicKeyCredential.isConditionalMediationAvailable?.())) {
        return;
    }

    const request = new AbortController();
    const renewal = setTimeout(() => {
        request.abort();
        whenVisible(offerInEmailField);
    }, RENEW_AFTER);

    waiting?.abort();
    waiting = request;
    request.signal.addEventListener('abort', () => clearTimeout(renewal));

    let credential;

    try {
        credential = await askForPasskey(button.dataset.challengeUrl, {
            mediation: 'conditional',
            signal: request.signal,
        });
    } catch {
        // Nobody asked for anything yet: there is nothing to say.
        clearTimeout(renewal);

        return;
    }

    clearTimeout(renewal);

    try {
        const { redirect } = await send(button.dataset.answerUrl, credential);

        window.location.assign(redirect);
    } catch (error) {
        show(button.closest('[data-passkey-scope]'), describe(error, false));
        offerInEmailField();
    }
}

function whenVisible(work) {
    if (!document.hidden) {
        work();

        return;
    }

    document.addEventListener('visibilitychange', () => whenVisible(work), { once: true });
}

document.querySelectorAll('[data-passkey-sign-in], [data-passkey-confirm]').forEach((button) => {
    button.addEventListener('click', () =>
        run(button, false, async () =>
            send(button.dataset.answerUrl, await askForPasskey(button.dataset.challengeUrl)),
        ),
    );
});

document.querySelectorAll('form[data-passkey-register]').forEach((form) => {
    form.addEventListener('submit', (event) => {
        event.preventDefault();

        run(form, true, async () => {
            const credential = await makePasskey(form.dataset.challengeUrl);

            return send(form.dataset.answerUrl, { name: form.elements.name.value, credential });
        });
    });
});

document.querySelectorAll('[data-close-dialog]').forEach((button) => {
    button.addEventListener('click', () => button.closest('dialog').close());
});

// The address of the panel is not the one in the browser: nothing signed here would be accepted.
document.querySelectorAll('[data-passkey-origin]').forEach((notice) => {
    notice.hidden = notice.dataset.passkeyOrigin === window.location.origin;
});

// Coming back with the browser's back button restores the page as it was left.
window.addEventListener('pageshow', () => {
    document
        .querySelectorAll('[data-passkey-sign-in], [data-passkey-confirm], [data-passkey-register] button')
        .forEach((button) => (button.disabled = false));
});

offerInEmailField();
