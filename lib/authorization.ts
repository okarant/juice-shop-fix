/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

// SECURITY FIX: Role-based access control middleware (T14, T18)

import { type Request, type Response, type NextFunction } from 'express'
import * as security from './insecurity'

export enum Role {
  CUSTOMER = 'customer',
  ADMIN = 'admin',
  ACCOUNTING = 'accounting',
  DELUXE = 'deluxe'
}

// SECURITY FIX: Role-based authorization middleware (T14)
export function requireRole (...allowedRoles: Role[]) {
  return (req: Request, res: Response, next: NextFunction) => {
    const user = security.authenticatedUsers.from(req)

    if (!user) {
      return res.status(401).json({ error: 'Authentication required' })
    }

    const userRole = user.data.role as Role

    if (!allowedRoles.includes(userRole)) {
      return res.status(403).json({ error: 'Insufficient privileges' })
    }

    next()
  }
}

// SECURITY FIX: Ownership verification middleware (T16, T17, T35)
export function requireOwnership (resourceIdParam: string, getUserId: (req: Request) => number | undefined) {
  return (req: Request, res: Response, next: NextFunction) => {
    const user = security.authenticatedUsers.from(req)

    if (!user) {
      return res.status(401).json({ error: 'Authentication required' })
    }

    const resourceUserId = getUserId(req)
    const currentUserId = user.data.id

    // Admin can access any resource
    if (user.data.role === Role.ADMIN) {
      return next()
    }

    // Regular users can only access their own resources
    if (resourceUserId !== undefined && resourceUserId !== currentUserId) {
      return res.status(403).json({ error: 'Access denied - you can only access your own resources' })
    }

    next()
  }
}

// SECURITY FIX: Protected fields that users cannot modify (T49)
const protectedFields = ['role', 'isActive', 'totpSecret', 'deluxeToken']

export function filterProtectedFields (allowedForAdmin = false) {
  return (req: Request, res: Response, next: NextFunction) => {
    const user = security.authenticatedUsers.from(req)

    if (!req.body || typeof req.body !== 'object') {
      return next()
    }

    // Only admins can modify protected fields
    const isAdmin = user?.data.role === Role.ADMIN

    for (const field of protectedFields) {
      if (req.body[field] !== undefined) {
        if (!isAdmin || !allowedForAdmin) {
          delete req.body[field]
        }
      }
    }

    next()
  }
}

// SECURITY FIX: Admin-only middleware (T50, T641)
export function requireAdmin () {
  return requireRole(Role.ADMIN)
}

// SECURITY FIX: Accounting-only middleware
export function requireAccounting () {
  return requireRole(Role.ADMIN, Role.ACCOUNTING)
}
