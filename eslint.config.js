const js = require('@eslint/js');
const globals = require('globals');

module.exports = [
    {
        ignores: ['lib/**', 'test/**'],
    },
    {
        files: ['js/**/*.js'],
        languageOptions: {
            ecmaVersion: 'latest',
            sourceType: 'script',
            globals: {
                ...globals.browser,
                ...globals.node,
                ...globals.es2021,
                totpAuth: 'readonly',
                qrcode: 'readonly',
            },
        },
        rules: {
            ...js.configs.recommended.rules,
            indent: ['warn', 4],
            'linebreak-style': ['warn', 'unix'],
            quotes: ['warn', 'single'],
            semi: ['error', 'always'],
            'no-var': 'warn',
            'prefer-const': 'warn',
            'no-unused-vars': ['warn', { argsIgnorePattern: '^_' }],
            'no-console': 'off',
            eqeqeq: ['error', 'always'],
            curly: ['warn', 'all'],
            'dot-notation': 'warn',
            'no-shadow': 'warn',
            'no-use-before-define': ['warn', { functions: false, classes: false }],
        },
    },
];
