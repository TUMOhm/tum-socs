import type { SystemCapabilities } from '../api/capabilitiesApi';

export interface UiExtensionModule {
  id: string;
  requiredFeature?: string;
  navLabel: string;
  routePath: string;
}

const registeredModules: UiExtensionModule[] = [];

export function registerUiExtension(module: UiExtensionModule): void {
  if (!registeredModules.some((m) => m.id === module.id)) {
    registeredModules.push(module);
  }
}

export function getEnabledUiExtensions(capabilities: SystemCapabilities): UiExtensionModule[] {
  const featureSet = new Set(capabilities.features);
  return registeredModules.filter((m) => !m.requiredFeature || featureSet.has(m.requiredFeature));
}

export function resetUiExtensionsForTests(): void {
  registeredModules.length = 0;
}
