// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

'use strict';

// n8n loads the files listed under "n8n" in package.json; this is for require() from scripts.
module.exports = {
  ...require('./lib/signature'),
  ...require('./credentials/TumOpenSiemApi.credentials'),
  ...require('./nodes/TumOpenSiemTrigger/TumOpenSiemTrigger.node'),
  ...require('./nodes/TumOpenSiem/TumOpenSiem.node'),
};
