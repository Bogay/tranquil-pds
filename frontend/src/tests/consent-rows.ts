function uniqueCheckbox(textSelector: string, containerSelector: string, text: string): HTMLInputElement {
  const inputs = Array.from(document.querySelectorAll(textSelector))
    .filter((candidate) => candidate.textContent === text)
    .map((candidate) => candidate.closest(containerSelector)?.querySelector("input"));
  const [input, ...others] = inputs;
  if (others.length > 0) throw new Error(`${inputs.length} checkboxes match "${text}"`);
  if (!(input instanceof HTMLInputElement)) throw new Error(`no checkbox for "${text}"`);
  return input;
}

export const rowCheckbox = (name: string): HTMLInputElement =>
  uniqueCheckbox(".consent-row-name", ".consent-row", name);

export const sectionCheckbox = (title: string): HTMLInputElement =>
  uniqueCheckbox(".consent-section-title", ".consent-section-head", title);
