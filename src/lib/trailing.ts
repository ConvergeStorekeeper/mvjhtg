// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
export function trimTrailing(value: string, char: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === char) end--;
  return end === value.length ? value : value.slice(0, end);
}
