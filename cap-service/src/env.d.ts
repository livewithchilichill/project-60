declare module '*.wasm' {
  const asset: WebAssembly.Module | ArrayBuffer;
  export default asset;
}

declare module '*.asset' {
  const source: string;
  export default source;
}
