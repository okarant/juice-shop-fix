/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

// SECURITY FIX: Enhanced redirect validation (T374)
function isValidRedirectUrl (url: string): boolean {
  if (!url) return false

  // Block protocol-relative URLs (//evil.com)
  if (url.startsWith('//')) return false

  // Block javascript: and data: protocols
  if (/^(javascript|data|vbscript):/i.test(url)) return false

  // Allow relative URLs
  if (url.startsWith('/') && !url.startsWith('//')) return true

  // For absolute URLs, check against allowlist
  return security.isRedirectAllowed(url)
}

export function performRedirect () {
  return ({ query }: Request, res: Response, next: NextFunction) => {
    const toUrl: string = query.to as string

    // SECURITY FIX: Enhanced URL validation (T374)
    if (!isValidRedirectUrl(toUrl)) {
      res.status(406)
      return next(new Error('Invalid redirect target: ' + toUrl))
    }

    if (security.isRedirectAllowed(toUrl)) {
      challengeUtils.solveIf(challenges.redirectCryptoCurrencyChallenge, () => { return toUrl === 'https://explorer.dash.org/address/Xr556RzuwX6hg5EGpkybbv5RanJoZN17kW' || toUrl === 'https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm' || toUrl === 'https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6' })
      challengeUtils.solveIf(challenges.redirectChallenge, () => { return isUnintendedRedirect(toUrl) })
      res.redirect(toUrl)
    } else {
      res.status(406)
      next(new Error('Unrecognized target URL for redirect: ' + toUrl))
    }
  }
}

function isUnintendedRedirect (toUrl: string) {
  let unintended = true
  for (const allowedUrl of security.redirectAllowlist) {
    unintended = unintended && !utils.startsWith(toUrl, allowedUrl)
  }
  return unintended
}
