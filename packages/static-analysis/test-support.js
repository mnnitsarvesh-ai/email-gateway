'use strict';
// `@email-gateway/static-analysis/test-support` for `moduleResolution: node10` (package `exports`
// subpaths are not resolved by tsc): re-exports the synthetic sample builders of the build.
// Development and test use only; nothing in a deployable imports it.
module.exports = require('./dist/fixtures.test-support');
