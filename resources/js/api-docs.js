import SwaggerUI from 'swagger-ui-dist/swagger-ui-es-bundle.js';

const container = document.getElementById('api-docs');
const root = document.documentElement;
const prefersDark = window.matchMedia('(prefers-color-scheme: dark)');

/** Swagger UI has a dark theme of its own, behind a class. */
function followTheme() {
    root.classList.toggle('dark-mode', root.dataset.theme ? root.dataset.theme === 'dark' : prefersDark.matches);
}

followTheme();
prefersDark.addEventListener('change', followTheme);
new MutationObserver(followTheme).observe(root, { attributeFilter: ['data-theme'] });

try {
    const response = await fetch(container.dataset.document, { headers: { Accept: 'application/json' } });

    if (!response.ok) throw new Error(`Le panel a répondu ${response.status}.`);

    const spec = await response.json();
    // The panel may be open under another address than its own, which the browser would refuse to call.
    spec.servers = [{ url: `${location.origin}/api/v1` }];

    SwaggerUI({
        domNode: container,
        spec,
        presets: [SwaggerUI.presets.apis],
        // Nothing leaves the panel, not even the description, and the token is forgotten with the page.
        validatorUrl: null,
        persistAuthorization: false,
        deepLinking: true,
        filter: true,
        defaultModelsExpandDepth: 0,
        displayRequestDuration: true,
    });
} catch {
    container.innerHTML = '<p role="alert">La documentation n\'a pas pu être chargée. Recharge la page.</p>';
}
