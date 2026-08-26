/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { AllHtmlEntities as Entities } from 'html-entities'
import config from 'config'
import fs from 'node:fs/promises'

import * as challengeUtils from '../lib/challengeUtils'
import { themes } from '../views/themes/themes'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'

const entities = new Entities()

function favicon () {
  return utils.extractFilename(config.get('application.favicon'))
}

function isSafeExpression (code: string): boolean {
  if (!code) return false

  // 1. Block dangerous keywords/identifiers completely (case insensitive)
  const forbiddenKeywords = [
    'global', 'process', 'require', 'module', 'child_process', 'exec', 'spawn', 'fork',
    'eval', 'function', 'constructor', 'prototype', '__proto__', 'this', 'window', 'document',
    'fs', 'path', 'os', 'metadata', 'env', 'mainmodule', 'get', 'set', 'define', 'property',
    'import', 'export', 'arguments', 'caller', 'reflect', 'proxy', 'symbol', 'object',
    'string', 'number', 'array', 'regexp', 'error', 'promise', 'await'
  ]
  const lowerCode = code.toLowerCase()
  for (const keyword of forbiddenKeywords) {
    if (lowerCode.includes(keyword)) {
      return false
    }
  }

  // 2. Block bracket notation (which can bypass dot notation checks, e.g. foo['bar'])
  if (code.includes('[') || code.includes(']')) {
    return false
  }

  // 3. Block any dots except those surrounded by digits (decimal numbers, e.g. 3.14)
  const dotMatches = code.match(/\./g)
  if (dotMatches) {
    const safeDotRegex = /\d\.\d/g
    const matchedDotsCount = (code.match(safeDotRegex) ?? []).length
    if (matchedDotsCount !== dotMatches.length) {
      return false
    }
  }

  // 4. Block function calls or method invocation:
  // Any word/identifier followed by an open parenthesis or backtick: E.g., foo(, foo `, etc.
  if (/\w+\s*\(/.test(code) || /\w+\s*`/.test(code)) {
    return false
  }

  // 5. Block backticks completely to prevent tagged template injection
  if (code.includes('`')) {
    return false
  }

  // 6. Block object creation / braces to prevent arbitrary JS blocks/objects
  if (code.includes('{') || code.includes('}')) {
    return false
  }

  // 7. Block backslashes to prevent unicode or hex escape sequence bypasses
  if (code.includes('\\')) {
    return false
  }

  return true
}

export function getUserProfile () {
  return async (req: Request, res: Response, next: NextFunction) => {
    let template: string
    try {
      template = await fs.readFile('views/userProfile.pug', { encoding: 'utf-8' })
    } catch (err) {
      next(err)
      return
    }

    const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
    if (!loggedInUser) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress)); return
    }

    let user: UserModel | null
    try {
      user = await UserModel.findByPk(loggedInUser.data.id)
    } catch (error) {
      next(error)
      return
    }

    if (!user) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
      return
    }

    let username = user.username

    if (username?.match(/#{(.*)}/) !== null && utils.isChallengeEnabled(challenges.usernameXssChallenge)) {
      req.app.locals.abused_ssti_bug = true
      const code = username?.substring(2, username.length - 1)
      try {
        if (!code || !isSafeExpression(code)) {
          throw new Error('Unsafe or empty expression')
        }
        username = String(eval(code)) // eslint-disable-line no-eval
      } catch (err) {
        username = '\\' + username
      }
    } else {
      username = '\\' + username
    }

    const themeKey = config.get<string>('application.theme') as keyof typeof themes
    const theme = themes[themeKey] || themes['bluegrey-lightgreen']

    if (username) {
      template = template.replace(/_username_/g, username)
    }
    template = template.replace(/_emailHash_/g, security.hash(user?.email))
    template = template.replace(/_title_/g, entities.encode(config.get<string>('application.name')))
    template = template.replace(/_favicon_/g, favicon())
    template = template.replace(/_bgColor_/g, theme.bgColor)
    template = template.replace(/_textColor_/g, theme.textColor)
    template = template.replace(/_navColor_/g, theme.navColor)
    template = template.replace(/_primLight_/g, theme.primLight)
    template = template.replace(/_primDark_/g, theme.primDark)
    template = template.replace(/_logo_/g, utils.extractFilename(config.get('application.logo')))

    try {
      const pug = (await import('pug')).default
      const fn = pug.compile(template)
      const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`

      challengeUtils.solveIf(challenges.usernameXssChallenge, () => {
        return username && user?.profileImage.match(/;[ ]*script-src(.)*'unsafe-inline'/g) !== null && utils.contains(username, '<script>alert(`xss`)</script>')
      })

      res.set({
        'Content-Security-Policy': CSP
      })

      res.send(fn(user))
    } catch (err) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
    }
  }
}
