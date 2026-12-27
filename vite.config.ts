import tailwindcss from '@tailwindcss/vite';
import laravel from 'laravel-vite-plugin';
import { defineConfig } from 'vite';

export default defineConfig({
    plugins: [
        laravel({
            input: [
                'resources/css/app.css',
                'resources/js/app.js',
                'resources/js/passkeys.js',
                'resources/js/dashboard.js',
                'resources/css/api-docs.css',
                'resources/js/api-docs.js',
                'resources/css/terminal.css',
                'resources/js/terminal.js',
            ],
            refresh: ['resources/views/**'],
            detectTls: false,
        }),
        tailwindcss(),
    ],
    // Browsers that know light-dark(): converting it for older ones breaks the blocks that stay dark in the light theme.
    build: { cssTarget: ['chrome123', 'edge123', 'firefox120', 'safari17.5'] },
    server: {
        host: 'localhost',
        watch: { ignored: ['**/storage/**', '**/target/**'] },
    },
});
