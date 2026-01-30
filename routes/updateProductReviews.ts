/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as db from '../data/mongodb'

// SECURITY FIX: Validate ID format (MarsDB uses string IDs)
function isValidId (id: unknown): boolean {
  if (typeof id !== 'string') return false
  // Check for valid ID format (alphanumeric, reasonable length)
  if (!/^[a-zA-Z0-9_-]{1,64}$/.test(id)) return false
  // Block potential injection attempts
  if (id.includes('$') || id.includes('{') || id.includes('}')) return false
  return true
}

// Sanitize input to remove MongoDB operators
function sanitizeMongoInput (input: string): string {
  if (typeof input !== 'string') return ''
  return input.replace(/\$/g, '').replace(/[{}]/g, '')
}

// vuln-code-snippet start noSqlReviewsChallenge forgedReviewChallenge
export function updateProductReviews () {
  return (req: Request, res: Response, next: NextFunction) => {
    const user = security.authenticatedUsers.from(req) // vuln-code-snippet vuln-line forgedReviewChallenge

    // SECURITY FIX: Validate ID format to prevent NoSQL injection
    const reviewId = req.body.id
    if (!isValidId(reviewId)) {
      return res.status(400).json({ error: 'Invalid review ID format' })
    }

    // Sanitize message to prevent NoSQL operator injection
    const sanitizedMessage = sanitizeMongoInput(String(req.body.message || ''))

    db.reviewsCollection.update( // vuln-code-snippet neutral-line forgedReviewChallenge
      { _id: reviewId }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
      { $set: { message: sanitizedMessage } },
      { multi: false } // vuln-code-snippet vuln-line noSqlReviewsChallenge
    ).then(
      (result: { modified: number, original: Array<{ author: any }> }) => {
        challengeUtils.solveIf(challenges.noSqlReviewsChallenge, () => { return result.modified > 1 }) // vuln-code-snippet hide-line
        challengeUtils.solveIf(challenges.forgedReviewChallenge, () => { return user?.data && result.original[0] && result.original[0].author !== user.data.email && result.modified === 1 }) // vuln-code-snippet hide-line
        res.json(result)
      }, (err: unknown) => {
        res.status(500).json(err)
      })
  }
}
// vuln-code-snippet end noSqlReviewsChallenge forgedReviewChallenge
