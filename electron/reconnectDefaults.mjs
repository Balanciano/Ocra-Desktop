export const defaultReconnectRelays = Object.freeze(['wss://relay.primal.net', 'wss://offchain.pub']);
export const reconnectRelays = value => Array.isArray(value) && value.length ? value : [...defaultReconnectRelays];
