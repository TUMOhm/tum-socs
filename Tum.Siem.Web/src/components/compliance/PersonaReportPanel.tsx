// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React from 'react';
import { type Language } from '../../i18n/translations';
import { ReportsCenterView } from './ReportsCenterView';

/** Reports Center entry panel wired from ComplianceView (replaces legacy 3-tab PersonaReportPanel). */
export const PersonaReportPanel: React.FC<{ lang: Language; canWrite?: boolean }> = ({ lang, canWrite = false }) => (
  <ReportsCenterView lang={lang} canWrite={canWrite} />
);
