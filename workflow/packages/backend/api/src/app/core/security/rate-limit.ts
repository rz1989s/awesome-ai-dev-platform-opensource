import RateLimitPlugin from '@fastify/rate-limit'
import { FastifyPluginAsyncTypebox } from '@fastify/type-provider-typebox'
import FastifyPlugin from 'fastify-plugin'
import { Redis } from 'ioredis'
import { AppSystemProp, networkUtils } from 'workflow-server-shared'
import { createRedisClient } from '../../database/redis-connection'
import { QueueMode, system } from '../../helper/system/system'

// SECURITY FIX: Rate limiting is now ALWAYS enabled for security
// Removed dangerous environment variable bypass
const API_RATE_LIMIT_AUTHN_ENABLED = true // ✅ SECURE: Always enabled

export const rateLimitModule: FastifyPluginAsyncTypebox = FastifyPlugin(
    async (app) => {
        // SECURITY FIX: Always apply rate limiting, implement fail-secure principle
        const redisClient = getRedisClient()
        
        await app.register(RateLimitPlugin, {
            global: false,
            keyGenerator: (req) => networkUtils.extractClientRealIp(req, system.get(AppSystemProp.CLIENT_REAL_IP_HEADER)),
            redis: redisClient,
            // SECURITY FIX: Fallback limits when Redis is unavailable
            max: redisClient ? 100 : 50, // Lower limits without Redis
            timeWindow: '15 minutes',
            // SECURITY FIX: Fail-secure when Redis connection fails
            skipOnError: false, // Don't bypass rate limiting on Redis errors
            onExceeded: (req, reply) => {
                app.log.warn(`Rate limit exceeded for IP: ${networkUtils.extractClientRealIp(req, system.get(AppSystemProp.CLIENT_REAL_IP_HEADER))}`)
            },
        })
        
        app.log.info('Rate limiting initialized with fail-secure configuration')
    },
)

const getRedisClient = (): Redis | undefined => {
    const redisIsNotConfigured =
    system.get<QueueMode>(AppSystemProp.QUEUE_MODE) !== QueueMode.REDIS

    if (redisIsNotConfigured) {
        return undefined
    }

    return createRedisClient({
        connectTimeout: 500,
        maxRetriesPerRequest: 1,
    })
}
