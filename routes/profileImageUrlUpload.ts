/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import { URL } from 'url'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

// SECURITY FIX: SSRF protection - validate URLs before making server-side requests
function isAllowedUrl (urlString: string): { allowed: boolean, error?: string } {
  try {
    const url = new URL(urlString)

    // Only allow http and https protocols
    if (!['http:', 'https:'].includes(url.protocol)) {
      return { allowed: false, error: 'Only HTTP and HTTPS protocols are allowed' }
    }

    // Block localhost and loopback addresses
    const blockedHosts = ['localhost', '127.0.0.1', '0.0.0.0', '::1', '[::1]']
    if (blockedHosts.includes(url.hostname.toLowerCase())) {
      return { allowed: false, error: 'Internal hosts are not allowed' }
    }

    // Block private IP ranges
    const privatePatterns = [
      /^10\./, // 10.0.0.0/8
      /^172\.(1[6-9]|2\d|3[01])\./, // 172.16.0.0/12
      /^192\.168\./, // 192.168.0.0/16
      /^169\.254\./, // Link-local
      /^fc00:/, // IPv6 private
      /^fe80:/ // IPv6 link-local
    ]

    if (privatePatterns.some(pattern => pattern.test(url.hostname))) {
      return { allowed: false, error: 'Private IP addresses are not allowed' }
    }

    // Block cloud metadata endpoints
    if (url.hostname === '169.254.169.254') {
      return { allowed: false, error: 'Cloud metadata endpoint is not allowed' }
    }

    return { allowed: true }
  } catch {
    return { allowed: false, error: 'Invalid URL format' }
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl

      // SECURITY FIX: Validate URL to prevent SSRF attacks
      const urlValidation = isAllowedUrl(url)
      if (!urlValidation.allowed) {
        return res.status(400).json({ error: urlValidation.error })
      }

      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          await UserModel.findByPk(loggedInUser.data.id).then(async (user: UserModel | null) => { return await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` }) }).catch((error: Error) => { next(error) })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
