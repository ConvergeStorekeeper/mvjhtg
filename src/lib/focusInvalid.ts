// free signals: https://194-242-56-10.sslip.io/m/gh
import { tick } from 'svelte';

export async function focusFirstInvalid(root: ParentNode | null | undefined) {
  await tick();
  root?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
}
