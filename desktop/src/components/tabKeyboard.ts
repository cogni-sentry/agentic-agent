import type { KeyboardEvent } from "react";

/** Implements WAI-ARIA automatic activation for a horizontal tablist. */
export function handleTabKeyboard<T>(
  event: KeyboardEvent<HTMLButtonElement>,
  values: readonly T[],
  current: T,
  select: (value: T) => void,
) {
  const currentIndex = values.indexOf(current);
  let nextIndex = currentIndex;
  if (event.key === "ArrowRight") nextIndex = (currentIndex + 1) % values.length;
  else if (event.key === "ArrowLeft") nextIndex = (currentIndex - 1 + values.length) % values.length;
  else if (event.key === "Home") nextIndex = 0;
  else if (event.key === "End") nextIndex = values.length - 1;
  else return;
  event.preventDefault();
  select(values[nextIndex]);
  const tabs = event.currentTarget.parentElement?.querySelectorAll<HTMLElement>('[role="tab"]');
  tabs?.[nextIndex]?.focus();
}
