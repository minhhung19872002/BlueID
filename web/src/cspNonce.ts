// The portal's CSP allows <style> only with this response's nonce (docs/00 D11, BUG-005). Ant Design passes the nonce
// for its own CSS, but helper libraries (rc-table, rc-util) also create <style> elements and do not: those were blocked
// (BUG-020). Every <style> created by the portal's own scripts gets the nonce here; script-src stays 'self'.

export const cspNonce = document.querySelector<HTMLMetaElement>('meta[name="csp-nonce"]')?.content;

if (cspNonce) {
  const create = document.createElement.bind(document);
  document.createElement = ((tagName: string, options?: ElementCreationOptions) => {
    const el = create(tagName, options);
    if (tagName.toLowerCase() === "style") {
      (el as HTMLStyleElement).nonce = cspNonce;
    }
    return el;
  }) as typeof document.createElement;
}
