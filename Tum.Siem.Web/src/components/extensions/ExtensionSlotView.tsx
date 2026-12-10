// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { Suspense } from 'react';
import type { UiExtensionModule } from '../../extensions/extensionRegistry';
import type { Language } from '../../i18n/translations';
import type { UserProfile } from '../../types/auth';

interface ExtensionErrorBoundaryProps {
  moduleName: string;
  children: React.ReactNode;
}

class ExtensionErrorBoundary extends React.Component<ExtensionErrorBoundaryProps, { error: Error | null }> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  render() {
    if (this.state.error) {
      return (
        <div className="p-6 rounded-[3px] border border-[var(--state-critical-border)] bg-[var(--state-critical-tint)] text-xs text-[var(--state-critical)] space-y-1">
          <div className="font-semibold">Extension module failed: {this.props.moduleName}</div>
          <div className="font-mono break-all">{this.state.error.message}</div>
        </div>
      );
    }
    return this.props.children;
  }
}

export interface ExtensionSlotViewProps {
  extension: UiExtensionModule;
  lang: Language;
  user: UserProfile;
}

export const ExtensionSlotView: React.FC<ExtensionSlotViewProps> = ({ extension, lang, user }) => {
  if (!extension.render) {
    return (
      <div className="p-6 rounded-[3px] border border-[var(--border-hairline)] bg-[var(--bg-surface)] text-xs text-[var(--ink-secondary)]">
        Module unavailable: no renderer registered for {extension.navLabel}.
      </div>
    );
  }

  return (
    <ExtensionErrorBoundary key={extension.id} moduleName={extension.navLabel}>
      <Suspense fallback={<div className="p-6 text-xs text-[var(--ink-muted)]">Loading module...</div>}>
        {extension.render({ lang, user })}
      </Suspense>
    </ExtensionErrorBoundary>
  );
};
