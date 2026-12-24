# Sanctum interface

React interface shared by the Sanctum apps. It holds no key and does no cryptography: every operation
goes through the `Api` interface (`src/api/types.ts`), implemented by the Rust side.

```sh
npm install
npm run dev     # http://127.0.0.1:5183 with sample data, password "demo"
npm test
npm run build
```

The fonts are Atkinson Hyperlegible Next and Mono (SIL Open Font License 1.1), chosen because `l`, `1`,
`I`, `O` and `0` cannot be confused.
