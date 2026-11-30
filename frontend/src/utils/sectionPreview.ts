export interface ScopedPreviewEntry {
  documentId: string;
  downloadUrl?: string;
}

export interface PreviewScope {
  role: string;
  userId: string;
  module: string;
  subsection?: string;
}

export function buildPreviewScopeKey(scope: PreviewScope): string {
  return `${scope.role}::${scope.userId}::${scope.module}::${scope.subsection || "default"}`;
}

export function getScopedPreview<T extends ScopedPreviewEntry>(
  store: Record<string, T>,
  scope: PreviewScope
): T | null {
  return store[buildPreviewScopeKey(scope)] ?? null;
}

export function setScopedPreview<T extends ScopedPreviewEntry>(
  store: Record<string, T>,
  scope: PreviewScope,
  value: T | null
): Record<string, T> {
  const key = buildPreviewScopeKey(scope);
  const existing = store[key];
  if (existing?.downloadUrl && existing.downloadUrl !== value?.downloadUrl) {
    try {
      URL.revokeObjectURL(existing.downloadUrl);
    } catch {
      // Ignore in non-DOM test environments
    }
  }
  if (!value) {
    const next = { ...store };
    delete next[key];
    return next;
  }
  return {
    ...store,
    [key]: value,
  };
}

export function clearScopedPreviews<T extends ScopedPreviewEntry>(
  store: Record<string, T>
): Record<string, T> {
  for (const entry of Object.values(store)) {
    if (entry?.downloadUrl) {
      try {
        URL.revokeObjectURL(entry.downloadUrl);
      } catch {
        // Ignore
      }
    }
  }
  return {};
}
