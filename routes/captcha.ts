/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { type Captcha } from '../data/types'
import { CaptchaModel } from '../models/captcha'
import crypto from 'crypto'

// Safe math calculation to avoid eval()
function safeCalculate (a: number, op1: string, b: number, op2: string, c: number): number {
  // Apply operator precedence: * first, then + and -
  let result: number

  // First pass: handle multiplication (higher precedence)
  if (op1 === '*') {
    const temp = a * b
    if (op2 === '*') {
      result = temp * c
    } else if (op2 === '+') {
      result = temp + c
    } else {
      result = temp - c
    }
  } else if (op2 === '*') {
    const temp = b * c
    if (op1 === '+') {
      result = a + temp
    } else {
      result = a - temp
    }
  } else {
    // No multiplication, evaluate left to right
    let temp: number
    if (op1 === '+') {
      temp = a + b
    } else {
      temp = a - b
    }
    if (op2 === '+') {
      result = temp + c
    } else {
      result = temp - c
    }
  }

  return result
}

export function captchas () {
  return async (req: Request, res: Response) => {
    const captchaId = req.app.locals.captchaId++
    const operators = ['*', '+', '-']

    // SECURITY FIX: Use cryptographically secure random for captcha (T156)
    const firstTerm = crypto.randomInt(1, 11)
    const secondTerm = crypto.randomInt(1, 11)
    const thirdTerm = crypto.randomInt(1, 11)

    const firstOperator = operators[crypto.randomInt(0, 3)]
    const secondOperator = operators[crypto.randomInt(0, 3)]

    const expression = firstTerm.toString() + firstOperator + secondTerm.toString() + secondOperator + thirdTerm.toString()
    // SECURITY FIX: Calculate math expression safely without eval
    const answer = safeCalculate(firstTerm, firstOperator, secondTerm, secondOperator, thirdTerm).toString()

    const captcha = {
      captchaId,
      captcha: expression,
      answer
    }
    const captchaInstance = CaptchaModel.build(captcha)
    await captchaInstance.save()
    res.json(captcha)
  }
}

export const verifyCaptcha = () => (req: Request, res: Response, next: NextFunction) => {
  CaptchaModel.findOne({ where: { captchaId: req.body.captchaId } }).then((captcha: Captcha | null) => {
    if ((captcha != null) && req.body.captcha === captcha.answer) {
      next()
    } else {
      res.status(401).send(res.__('Wrong answer to CAPTCHA. Please try again.'))
    }
  }).catch((error: Error) => {
    next(error)
  })
}
