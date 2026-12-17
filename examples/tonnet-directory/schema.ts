export interface RelayEntry {
  id: string;
  adnlPubkey: string;
  endpoint: string;
  region: string;
  operator: string;
  healthy: boolean;
  updatedAt: number;
}

export function encodeRelay(entry: RelayEntry): string {
  return JSON.stringify(entry);
}

export function decodeRelay(raw: string): RelayEntry {
  return JSON.parse(raw) as RelayEntry;
}
