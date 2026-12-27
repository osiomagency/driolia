import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { rspack } from '@rspack/core';

const { version } = JSON.parse(readFileSync('package.json', 'utf8'));
const today = new Date().toISOString().slice(0, 10);

export default {
    mode: 'production',
    context: resolve('src'),
    entry: { module: './module.ts' },
    // Grafana loads a plugin as an AMD module and provides these libraries itself.
    externals: ['react', 'rxjs', '@grafana/data', '@grafana/runtime', '@grafana/ui'],
    output: {
        path: resolve('dist'),
        filename: '[name].js',
        library: { type: 'amd' },
        clean: true,
    },
    resolve: { extensions: ['.ts', '.tsx', '.js'] },
    module: {
        rules: [
            {
                test: /\.tsx?$/,
                loader: 'builtin:swc-loader',
                options: {
                    jsc: {
                        parser: { syntax: 'typescript', tsx: true },
                        // React.createElement exists in the React 18 of Grafana 12 and in the React 19 of Grafana 13.
                        transform: { react: { runtime: 'classic' } },
                        target: 'es2022',
                    },
                },
            },
        ],
    },
    plugins: [
        new rspack.CopyRspackPlugin({
            patterns: [
                {
                    from: 'plugin.json',
                    transform: (content) =>
                        content.toString().replace('%VERSION%', version).replace('%TODAY%', today),
                },
                { from: 'img', to: 'img' },
                { from: 'dashboards', to: 'dashboards' },
                { from: '../README.md' },
            ],
        }),
    ],
};
