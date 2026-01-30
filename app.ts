/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

// SECURITY FIX: Global error handling to prevent information leakage (T1204)
process.on('uncaughtException', (err: Error) => {
  console.error('Uncaught Exception:', err.message)
  // Log error without stack trace in production
  if (process.env.NODE_ENV !== 'production') {
    console.error(err.stack)
  }
  process.exit(1)
})

process.on('unhandledRejection', (reason: unknown) => {
  console.error('Unhandled Rejection:', reason instanceof Error ? reason.message : reason)
  if (process.env.NODE_ENV !== 'production' && reason instanceof Error) {
    console.error(reason.stack)
  }
})

async function app () {
  const { default: validateDependencies } = await import('./lib/startup/validateDependenciesBasic')
  await validateDependencies()

  const server = await import('./server')
  await server.start()
}

app()
  .catch(err => {
    // SECURITY FIX: Don't expose error details in production (T1204)
    console.error('Application failed to start:', err.message)
    if (process.env.NODE_ENV !== 'production') {
      console.error(err.stack)
    }
    process.exit(1)
  })
