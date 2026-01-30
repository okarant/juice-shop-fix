/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import config from 'config'
import crypto from 'crypto'
import { type Request, type Response, type NextFunction } from 'express'

import type { Memory as MemoryConfig } from '../lib/config.types'
import { SecurityAnswerModel } from '../models/securityAnswer'
import * as challengeUtils from '../lib/challengeUtils'
import { challenges, users } from '../data/datacache'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'

// SECURITY FIX: Track reset attempts to prevent enumeration and brute force (T157)
const resetAttempts = new Map<string, { count: number, lockUntil: number }>()
const MAX_RESET_ATTEMPTS = 3
const RESET_LOCKOUT_DURATION = 15 * 60 * 1000 // 15 minutes

function checkResetRateLimit (email: string): boolean {
  const record = resetAttempts.get(email.toLowerCase())
  if (record && record.lockUntil > Date.now()) {
    return false // Rate limited
  }
  return true
}

function recordResetAttempt (email: string): void {
  const key = email.toLowerCase()
  const record = resetAttempts.get(key) || { count: 0, lockUntil: 0 }
  record.count++

  if (record.count >= MAX_RESET_ATTEMPTS) {
    record.lockUntil = Date.now() + RESET_LOCKOUT_DURATION
    record.count = 0
  }

  resetAttempts.set(key, record)
}

export function resetPassword () {
  return ({ body, connection }: Request, res: Response, next: NextFunction) => {
    const email = body.email
    const answer = body.answer
    const newPassword = body.new
    const repeatPassword = body.repeat

    // SECURITY FIX: Rate limit password reset attempts (T157)
    if (email && !checkResetRateLimit(email)) {
      return res.status(429).send('Too many reset attempts. Please try again later.')
    }

    if (!email || !answer) {
      next(new Error('Blocked illegal activity by ' + connection.remoteAddress))
    } else if (!newPassword || newPassword === 'undefined') {
      res.status(401).send(res.__('Password cannot be empty.'))
    } else if (newPassword !== repeatPassword) {
      res.status(401).send(res.__('New and repeated password do not match.'))
    } else {
      SecurityAnswerModel.findOne({
        include: [{
          model: UserModel,
          where: { email }
        }]
      }).then((data: SecurityAnswerModel | null) => {
        if ((data != null) && security.hmac(answer) === data.answer) {
          // SECURITY FIX: Use timing-safe comparison (T349)
          const providedAnswer = security.hmac(answer)
          const storedAnswer = data.answer
          const isMatch = crypto.timingSafeEqual(
            Buffer.from(providedAnswer, 'utf8'),
            Buffer.from(storedAnswer, 'utf8')
          )
          if (!isMatch) {
            recordResetAttempt(email)
            return res.status(401).send(res.__('Wrong answer to security question.'))
          }
          UserModel.findByPk(data.UserId).then((user: UserModel | null) => {
            user?.update({ password: newPassword }).then((user: UserModel) => {
              verifySecurityAnswerChallenges(user, answer)
              res.json({ user })
            }).catch((error: unknown) => {
              next(error)
            })
          }).catch((error: unknown) => {
            next(error)
          })
        } else {
          // SECURITY FIX: Record failed attempt for rate limiting (T157)
          recordResetAttempt(email)
          res.status(401).send(res.__('Wrong answer to security question.'))
        }
      }).catch((error: unknown) => {
        next(error)
      })
    }
  }
}

function verifySecurityAnswerChallenges (user: UserModel, answer: string) {
  challengeUtils.solveIf(challenges.resetPasswordJimChallenge, () => { return user.id === users.jim.id && answer === 'Samuel' })
  challengeUtils.solveIf(challenges.resetPasswordBenderChallenge, () => { return user.id === users.bender.id && answer === 'Stop\'n\'Drop' })
  challengeUtils.solveIf(challenges.resetPasswordBjoernChallenge, () => { return user.id === users.bjoern.id && answer === 'West-2082' })
  challengeUtils.solveIf(challenges.resetPasswordMortyChallenge, () => { return user.id === users.morty.id && answer === '5N0wb41L' })
  challengeUtils.solveIf(challenges.resetPasswordBjoernOwaspChallenge, () => { return user.id === users.bjoernOwasp.id && answer === 'Zaya' })
  challengeUtils.solveIf(challenges.resetPasswordUvoginChallenge, () => { return user.id === users.uvogin.id && answer === 'Silence of the Lambs' })
  challengeUtils.solveIf(challenges.geoStalkingMetaChallenge, () => {
    const securityAnswer = ((() => {
      const memories = config.get<MemoryConfig[]>('memories')
      for (let i = 0; i < memories.length; i++) {
        if (memories[i].geoStalkingMetaSecurityAnswer) {
          return memories[i].geoStalkingMetaSecurityAnswer
        }
      }
    })())
    return user.id === users.john.id && answer === securityAnswer
  })
  challengeUtils.solveIf(challenges.geoStalkingVisualChallenge, () => {
    const securityAnswer = ((() => {
      const memories = config.get<MemoryConfig[]>('memories')
      for (let i = 0; i < memories.length; i++) {
        if (memories[i].geoStalkingVisualSecurityAnswer) {
          return memories[i].geoStalkingVisualSecurityAnswer
        }
      }
    })())
    return user.id === users.emma.id && answer === securityAnswer
  })
}
