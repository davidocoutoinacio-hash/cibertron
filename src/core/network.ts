import { BlockList, isIP, isIPv6 } from 'node:net';

const blocked4 = new BlockList();
for (const [net, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
] as const) blocked4.addSubnet(net, prefix, 'ipv4');

// IPv6: só unicast global, menos faixas que embutem ou redirecionam para outros endereços.
const global6 = new BlockList();
global6.addSubnet('2000::', 3, 'ipv6');
const blocked6 = new BlockList();
blocked6.addSubnet('2001::', 23, 'ipv6');
blocked6.addSubnet('2001:db8::', 32, 'ipv6');
blocked6.addSubnet('2002::', 16, 'ipv6');

/** Endereço roteável na internet (não privado, loopback, reservado ou de documentação). */
export function isPublicAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) return !blocked4.check(address, 'ipv4');
  if (family === 6) return global6.check(address, 'ipv6') && !blocked6.check(address, 'ipv6');
  return false;
}

function expandIPv6(address: string): string[] {
  const [head = '', tail] = address.split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const zeros = tail === undefined ? 0 : 8 - left.length - right.length;
  return [...left, ...Array<string>(zeros).fill('0'), ...right];
}

/** IPv6 é agrupado por /64, senão um único atacante tem endereços quase infinitos. */
export function networkKey(address: string): string {
  if (!isIPv6(address) || address.includes('.')) return address;
  return expandIPv6(address).slice(0, 4).join(':') + '::/64';
}

/** Rede vizinha (/24 IPv4, /48 IPv6): onde um atacante costuma conseguir IPs novos. */
export function subnetKey(address: string): string {
  if (isIP(address) === 4) return `${address.split('.').slice(0, 3).join('.')}.0/24`;
  if (isIPv6(address) && !address.includes('.')) return expandIPv6(address).slice(0, 3).join(':') + '::/48';
  return address;
}

/**
 * IP real do cliente a partir do X-Forwarded-For, atrás de `hops` proxies SEUS.
 * Usa a entrada que o seu proxy mais externo adicionou; as anteriores foram escritas
 * pelo próprio cliente e podem ser falsas.
 */
export function forwardedClientIp(headerValue: string | null | undefined, hops: number, fallback: string): string {
  if (!Number.isInteger(hops) || hops < 1) throw new Error('hops deve ser inteiro >= 1');
  const list = (headerValue ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  const candidate = list[list.length - hops];
  return candidate && isIP(candidate) ? candidate : fallback;
}

/** Lista de IPs/redes (CIDR) liberados. Devolve o teste. */
export function createAllowList(entries: readonly string[]): (ip: string) => boolean {
  const list = new BlockList();
  for (const entry of entries) {
    const [address = '', prefix] = entry.split('/');
    const family = isIP(address) === 6 ? 'ipv6' : 'ipv4';
    if (prefix === undefined) list.addAddress(address, family);
    else list.addSubnet(address, Number(prefix), family);
  }
  return (ip) => {
    const family = isIP(ip);
    return family !== 0 && list.check(ip, family === 6 ? 'ipv6' : 'ipv4');
  };
}
