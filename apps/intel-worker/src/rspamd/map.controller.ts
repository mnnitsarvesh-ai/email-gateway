import { Controller, Get, Headers, Inject, Res, VERSION_NEUTRAL } from '@nestjs/common';
import { Public } from '@email-gateway/common';
import type { Response } from 'express';
import { conditionalAnswer } from './map-builder';
import { RspamdMapService } from './map-service';

export const RSPAMD_MAP_SERVICE = Symbol('RSPAMD_MAP_SERVICE');

/**
 * `GET /maps/eg-bad-url-hosts.map` (TI16): 404 while `TI_RSPAMD_MAP_ENABLED` is off, 503 until the
 * first build, else the map with `ETag` / `Last-Modified` and `304` for a matching conditional
 * request. The port is reachable only from rspamd and monitoring (NetworkPolicy).
 */
@Public()
@Controller({ path: 'maps', version: VERSION_NEUTRAL })
export class RspamdMapController {
  constructor(@Inject(RSPAMD_MAP_SERVICE) private readonly maps: RspamdMapService) {}

  @Get('eg-bad-url-hosts.map')
  map(
    @Headers('if-none-match') ifNoneMatch: string | undefined,
    @Headers('if-modified-since') ifModifiedSince: string | undefined,
    @Res() res: Response,
  ): void {
    if (!this.maps.enabled) {
      res.status(404).type('text/plain').send('not found');
      return;
    }
    const snapshot = this.maps.current();
    if (!snapshot) {
      res.status(503).set('Retry-After', '30').type('text/plain').send('map not built yet');
      return;
    }
    res.set('ETag', snapshot.etag);
    res.set('Last-Modified', snapshot.lastModified.toUTCString());
    res.set('Cache-Control', 'no-cache');
    if (
      conditionalAnswer({ ifNoneMatch, ifModifiedSince }, snapshot.etag, snapshot.lastModified) ===
      'not_modified'
    ) {
      res.status(304).end();
      return;
    }
    res.status(200).type('text/plain; charset=utf-8').send(snapshot.body);
  }
}
