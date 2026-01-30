/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

// SECURITY FIX: Safe order line parser - no code execution
interface OrderLine {
  productId: number
  quantity: number
  customerReference?: string
}

function parseOrderLines (data: string): OrderLine[] {
  try {
    // Only accept JSON array format, no code execution
    const parsed = JSON.parse(data)
    if (!Array.isArray(parsed)) {
      throw new Error('Order lines must be an array')
    }
    return parsed.map((line: unknown) => {
      if (typeof line !== 'object' || line === null) {
        throw new Error('Invalid order line format')
      }
      const obj = line as Record<string, unknown>
      return {
        productId: Number(obj.productId) || 0,
        quantity: Number(obj.quantity) || 0,
        customerReference: typeof obj.customerReference === 'string' ? obj.customerReference : undefined
      }
    })
  } catch {
    return []
  }
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    // SECURITY FIX: Remove vm.runInContext and safeEval - never execute user input
    const orderLinesData = body.orderLinesData || '[]'

    try {
      // Parse order lines safely without code execution
      const orderLines = parseOrderLines(orderLinesData)

      if (orderLines.length === 0 && orderLinesData !== '[]') {
        return res.status(400).json({ error: 'Invalid order lines format. Expected JSON array.' })
      }

      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    } catch (err) {
      next(err)
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
