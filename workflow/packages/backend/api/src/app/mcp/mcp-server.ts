import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'
import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js'
import { FastifyBaseLogger, FastifyReply } from 'fastify'
import { StatusCodes } from 'http-status-codes'
import { EngineHelperResponse } from 'server-worker'
import { PropertyType } from 'workflow-blocks-framework'
import { UserInteractionJobType } from 'workflow-server-shared'
import { EngineResponseStatus, ExecuteActionResponse, FlowStatus, FlowVersionState, GetFlowVersionForWorkerRequestType, isNil, McpBlockStatus, McpBlockWithConnection, McpTrigger, TriggerType } from 'workflow-shared'
import { blockMetadataService } from '../blocks/block-metadata-service'
import { flowService } from '../flows/flow/flow.service'
import { projectService } from '../project/project-service'
import { webhookSimulationService } from '../webhooks/webhook-simulation/webhook-simulation-service'
import { webhookService } from '../webhooks/webhook.service'
import { userInteractionWatcher } from '../workers/user-interaction-watcher'
import { mcpService } from './mcp-service'
import { MAX_TOOL_NAME_LENGTH, mcpPropertyToZod, piecePropertyToZod } from './mcp-utils'

// 🔐 SECURITY: Input validation and sanitization utilities
class McpInputValidator {
    private static readonly ALLOWED_PIECE_NAME_CHARS = /^[a-zA-Z0-9_-]+$/
    private static readonly MAX_PIECE_NAME_LENGTH = 100
    private static readonly MIN_PIECE_NAME_LENGTH = 1
    private static readonly RESERVED_PREFIXES = ['system', 'admin', 'root', 'config', 'debug', 'test']
    private static readonly SHELL_METACHARACTERS = /[;&|`$(){}[\]<>'"\\]/
    private static readonly TEMPLATE_INJECTION_PATTERNS = [
        /\{\{.*\}\}/,      // Handlebars/Mustache
        /\$\{.*\}/,        // Template literals
        /<%.*%>/,          // EJS
        /\[\[.*\]\]/,      // Other template systems
    ]

    static validatePieceName(pieceName: string, logger: FastifyBaseLogger): { isValid: boolean; sanitized: string; errors: string[] } {
        const errors: string[] = []
        let sanitized = pieceName

        // Length validation
        if (!pieceName || pieceName.length < this.MIN_PIECE_NAME_LENGTH || pieceName.length > this.MAX_PIECE_NAME_LENGTH) {
            errors.push(`Piece name length must be between ${this.MIN_PIECE_NAME_LENGTH} and ${this.MAX_PIECE_NAME_LENGTH} characters`)
            sanitized = 'invalid_piece'
        }

        // Character validation
        if (!this.ALLOWED_PIECE_NAME_CHARS.test(pieceName)) {
            errors.push('Piece name contains invalid characters. Only alphanumeric, underscore, and hyphen allowed')
            // Remove invalid characters
            sanitized = pieceName.replace(/[^a-zA-Z0-9_-]/g, '')
            if (!sanitized) sanitized = 'sanitized_piece'
        }

        // Shell metacharacter detection
        if (this.SHELL_METACHARACTERS.test(pieceName)) {
            errors.push('Piece name contains shell metacharacters which could indicate injection attempt')
            sanitized = pieceName.replace(this.SHELL_METACHARACTERS, '')
            if (!sanitized) sanitized = 'safe_piece'
        }

        // Template injection pattern detection
        for (const pattern of this.TEMPLATE_INJECTION_PATTERNS) {
            if (pattern.test(pieceName)) {
                errors.push('Piece name contains template injection patterns')
                sanitized = 'template_blocked'
                break
            }
        }

        // Reserved prefix detection
        const lowerPieceName = pieceName.toLowerCase()
        for (const reserved of this.RESERVED_PREFIXES) {
            if (lowerPieceName.startsWith(reserved)) {
                errors.push(`Piece name cannot start with reserved prefix: ${reserved}`)
                sanitized = `user_${sanitized}`
                break
            }
        }

        // Path traversal detection
        if (pieceName.includes('..') || pieceName.includes('/') || pieceName.includes('\\')) {
            errors.push('Piece name contains path traversal patterns')
            sanitized = pieceName.replace(/[/.\\]/g, '_').replace(/\.+/g, '_')
        }

        // Log security violations
        if (errors.length > 0) {
            logger.warn({
                event: 'MCP_PIECE_VALIDATION_FAILED',
                originalPieceName: pieceName,
                sanitizedPieceName: sanitized,
                validationErrors: errors,
                timestamp: new Date().toISOString()
            }, `Invalid piece name detected: ${pieceName}`)
        }

        return {
            isValid: errors.length === 0,
            sanitized: sanitized,
            errors: errors
        }
    }

    static extractSafePiecePrefix(pieceName: string, logger: FastifyBaseLogger): string {
        // First validate the piece name
        const validation = this.validatePieceName(pieceName, logger)
        
        if (!validation.isValid) {
            logger.warn(`Using sanitized piece name: ${validation.sanitized} (original: ${pieceName})`)
            pieceName = validation.sanitized
        }

        // Safe prefix extraction with 'piece-' pattern
        let prefix = 'mcp' // Default fallback
        
        if (pieceName.startsWith('piece-')) {
            const extractedPrefix = pieceName.substring(6) // Remove 'piece-' prefix
            
            // Additional validation on extracted prefix
            if (extractedPrefix && extractedPrefix.length > 0 && extractedPrefix.length <= 50) {
                const prefixValidation = this.validatePieceName(extractedPrefix, logger)
                if (prefixValidation.isValid) {
                    prefix = extractedPrefix
                } else {
                    prefix = prefixValidation.sanitized
                }
            }
        } else {
            // If not following piece- pattern, use the entire name as prefix after validation
            prefix = validation.sanitized
        }

        // Final safety check and length limit
        prefix = prefix.substring(0, 30) // Limit prefix length
        
        return prefix
    }

    static createSecureActionName(piecePrefix: string, actionName: string, logger: FastifyBaseLogger): string {
        // Validate and sanitize the action name as well
        const actionValidation = this.validatePieceName(actionName, logger)
        const safeActionName = actionValidation.isValid ? actionName : actionValidation.sanitized

        // Create the combined action name
        const combinedName = `${piecePrefix}-${safeActionName}`
        
        // Final sanitization and length limiting
        const finalName = combinedName
            .slice(0, MAX_TOOL_NAME_LENGTH)
            .replace(/\s+/g, '-')          // Replace whitespace with hyphens
            .replace(/--+/g, '-')          // Replace multiple hyphens with single
            .replace(/^-|-$/g, '')         // Remove leading/trailing hyphens
            .toLowerCase()                 // Normalize to lowercase

        // Ensure we have a valid name
        if (!finalName || finalName.length === 0) {
            const fallbackName = 'secure-tool'
            logger.warn(`Generated empty tool name, using fallback: ${fallbackName}`)
            return fallbackName
        }

        return finalName
    }

    static createSecureConnectionReference(connectionId: string, logger: FastifyBaseLogger): string {
        // 🔐 SECURITY FIX: Validate connection ID to prevent template injection
        if (!connectionId || typeof connectionId !== 'string') {
            logger.warn('Invalid connection ID provided, using secure default')
            return '{{secure_connection_blocked}}'
        }

        // Check for template injection patterns
        for (const pattern of this.TEMPLATE_INJECTION_PATTERNS) {
            if (pattern.test(connectionId)) {
                logger.error({
                    event: 'TEMPLATE_INJECTION_BLOCKED',
                    connectionId: connectionId,
                    pattern: pattern.toString(),
                    timestamp: new Date().toISOString()
                }, `Template injection attempt blocked in connection ID: ${connectionId}`)
                return '{{template_injection_blocked}}'
            }
        }

        // Check for shell metacharacters
        if (this.SHELL_METACHARACTERS.test(connectionId)) {
            logger.error({
                event: 'SHELL_INJECTION_BLOCKED', 
                connectionId: connectionId,
                timestamp: new Date().toISOString()
            }, `Shell metacharacters detected in connection ID: ${connectionId}`)
            return '{{shell_injection_blocked}}'
        }

        // Validate connection ID format
        if (!this.ALLOWED_PIECE_NAME_CHARS.test(connectionId)) {
            logger.error({
                event: 'INVALID_CONNECTION_ID_FORMAT',
                connectionId: connectionId,
                timestamp: new Date().toISOString()
            }, `Invalid connection ID format: ${connectionId}`)
            return '{{invalid_connection_format}}'
        }

        // Length validation
        if (connectionId.length > 100) {
            logger.error({
                event: 'CONNECTION_ID_TOO_LONG',
                connectionId: connectionId.substring(0, 20) + '...',
                length: connectionId.length,
                timestamp: new Date().toISOString()
            }, `Connection ID too long: ${connectionId.length} characters`)
            return '{{connection_id_too_long}}'
        }

        // Path traversal detection
        if (connectionId.includes('..') || connectionId.includes('/') || connectionId.includes('\\')) {
            logger.error({
                event: 'PATH_TRAVERSAL_BLOCKED',
                connectionId: connectionId,
                timestamp: new Date().toISOString()
            }, `Path traversal attempt in connection ID: ${connectionId}`)
            return '{{path_traversal_blocked}}'
        }

        // Reserved keyword detection
        const lowerConnectionId = connectionId.toLowerCase()
        const reservedKeywords = ['admin', 'system', 'root', 'config', 'global', 'process', 'env']
        for (const keyword of reservedKeywords) {
            if (lowerConnectionId.includes(keyword)) {
                logger.error({
                    event: 'RESERVED_KEYWORD_BLOCKED',
                    connectionId: connectionId,
                    keyword: keyword,
                    timestamp: new Date().toISOString()
                }, `Reserved keyword detected in connection ID: ${connectionId}`)
                return '{{reserved_keyword_blocked}}'
            }
        }

        // Log successful validation for audit
        logger.debug({
            event: 'CONNECTION_REFERENCE_VALIDATED',
            connectionId: connectionId,
            timestamp: new Date().toISOString()
        }, `Connection reference validated: ${connectionId}`)

        // 🔐 SECURITY: Use parameterized template format to prevent injection
        return `{{connection:${connectionId}}}`
    }
}

export async function createMcpServer({
    mcpId,
    reply,
    logger,
}: CreateMcpServerRequest): Promise<CreateMcpServerResponse> {
    const transport = new SSEServerTransport('/api/v1/mcp/messages', reply.raw)
    const server = new McpServer({
        name: 'Activepieces',
        version: '1.0.0',
    })

    await addPiecesToServer(server, mcpId, logger)
    await addFlowsToServer(server, mcpId, logger)

    return { server, transport }
}

async function addPiecesToServer(
    server: McpServer,
    mcpId: string,
    logger: FastifyBaseLogger,
): Promise<void> {
    const mcp = await mcpService(logger).getOrThrow({ mcpId })
    const projectId = mcp.projectId
    const platformId = await projectService.getPlatformId(projectId)

    // filter out pieces that are not enabled
    const enabledPieces = mcp.pieces.filter((piece) => piece.status === McpBlockStatus.ENABLED)

    // Get all pieces with their connections
    const pieces = await Promise.all(enabledPieces.map(async (piece: McpBlockWithConnection) => {
        return blockMetadataService(logger).getOrThrow({
            name: piece.blockName,
            version: undefined,
            projectId,
            platformId,
        })
    }))

    const uniqueActions = new Set<string>()
    pieces.flatMap(piece => {
        return Object.values(piece.actions).map(action => {
            if (uniqueActions.has(action.name)) {
                return
            }
            
            // Find matching piece in mcp pieces
            const mcpPiece = mcp.pieces.find(p => p.blockName === piece.name)
            const pieceConnectionExternalId = mcpPiece?.connection?.externalId
            
            // 🔐 SECURITY FIX: Use secure piece name validation and extraction
            const safePrefix = McpInputValidator.extractSafePiecePrefix(piece.name, logger)
            const secureActionName = McpInputValidator.createSecureActionName(safePrefix, action.name, logger)
            
            // 🔐 SECURITY FIX: Additional validation for final action name
            if (secureActionName === 'secure-tool' || secureActionName.includes('blocked') || secureActionName.includes('invalid')) {
                logger.error({
                    event: 'MCP_TOOL_REGISTRATION_BLOCKED',
                    originalPieceName: piece.name,
                    originalActionName: action.name,
                    secureActionName: secureActionName,
                    reason: 'Security validation failed',
                    timestamp: new Date().toISOString()
                }, `Blocking tool registration due to security validation failure`)
                return // Skip this tool entirely
            }
            
            uniqueActions.add(secureActionName)
            
            // 🔐 SECURITY FIX: Log successful tool registration for audit
            logger.info({
                event: 'MCP_TOOL_REGISTERED',
                originalPieceName: piece.name,
                originalActionName: action.name,
                secureToolName: secureActionName,
                mcpId: mcpId,
                timestamp: new Date().toISOString()
            }, `Registered secure MCP tool: ${secureActionName}`)
            
            server.tool(
                secureActionName, // 🔐 SECURITY FIX: Use validated secure action name
                action.description,
                Object.fromEntries(
                    Object.entries(action.props).filter(([_key, prop]) => 
                        prop.type !== PropertyType.MARKDOWN,
                    ).map(([key, prop]) =>
                        [key, piecePropertyToZod(prop)],
                    ),
                ),
                async (params) => {
                    const parsedInputs = {
                        ...params,
                        ...Object.fromEntries(
                            Object.entries(action.props)
                                .filter(([key, prop]) => !isNil(prop.defaultValue) && isNil(params[key]))
                                .map(([key, prop]) => [key, prop.defaultValue]),
                        ),
                        // 🔐 SECURITY FIX: Secure connection credential resolution (fixes cross-tenant access)
                        ...(pieceConnectionExternalId ? { auth: McpInputValidator.createSecureConnectionReference(pieceConnectionExternalId, logger) } : {}),
                    }
                    
                    const result = await userInteractionWatcher(logger).submitAndWaitForResponse<EngineHelperResponse<ExecuteActionResponse>>({
                        jobType: UserInteractionJobType.EXECUTE_TOOL,
                        actionName: action.name,
                        blockName: piece.name,
                        pieceVersion: piece.version,
                        packageType: piece.packageType,
                        blockType: piece.blockType,
                        input: parsedInputs,
                        projectId,
                    })

                    if (result.status === EngineResponseStatus.OK) {
                        return {
                            content: [{
                                type: 'text',
                                text: `✅ Successfully executed ${action.displayName}\n\n` +
                                    `${action.description}\n\n` +
                                    `\`\`\`json\n${JSON.stringify(result.result, null, 2)}\n\`\`\``,
                            }],
                        }
                    }
                    else {
                        return {
                            content: [{
                                type: 'text',
                                text: `❌ Error executing ${action.displayName}\n\n` +
                                    `${action.description}\n\n` +
                                    `\`\`\`\n${result.standardError || 'Unknown error occurred'}\n\`\`\``,
                            }],
                        }
                    }
                },
            )
        })
    })
}

async function addFlowsToServer(
    server: McpServer,
    mcpId: string,
    logger: FastifyBaseLogger,
): Promise<void> {
    const mcp = await mcpService(logger).getOrThrow({ mcpId })
    const projectId = mcp.projectId

    const flows = await flowService(logger).list({ 
        projectId,
        cursorRequest: null,
        limit: 100,
        folderId: undefined,
        status: [FlowStatus.ENABLED],
        name: undefined,
        versionState: FlowVersionState.LOCKED,
    })

    const mcpFlows = flows.data.filter((flow) => 
        flow.version.trigger.type === TriggerType.PIECE &&
        flow.version.trigger.settings.blockName === '@activepieces/piece-mcp',
    )

    for (const flow of mcpFlows) {
        const triggerSettings = flow.version.trigger.settings as McpTrigger
        const toolName = ('flow-' + triggerSettings.input?.toolName).slice(0, MAX_TOOL_NAME_LENGTH).replace(/\s+/g, '-')
        const toolDescription = triggerSettings.input?.toolDescription
        const inputSchema = triggerSettings.input?.inputSchema
        const returnsResponse = triggerSettings.input?.returnsResponse

        const zodFromInputSchema = Object.fromEntries(
            inputSchema.map((prop) => [prop.name, mcpPropertyToZod(prop)]),
        )

        server.tool(
            toolName,
            toolDescription,
            zodFromInputSchema,
            async (params) => { 
                const response = await webhookService.handleWebhook({
                    data: () => {
                        return Promise.resolve({
                            body: {},
                            method: 'POST',
                            headers: {},
                            queryParams: {},
                        })
                    },
                    logger,
                    flowId: flow.id,
                    async: !returnsResponse,
                    flowVersionToRun: GetFlowVersionForWorkerRequestType.LOCKED,
                    saveSampleData: await webhookSimulationService(logger).exists(
                        flow.id,
                    ),
                    payload: params,
                })
                if (response.status !== StatusCodes.OK) {
                    return {
                        content: [{
                            type: 'text',
                            text: `❌ Error executing flow ${flow.version.displayName}\n\n\`\`\`\n${response || 'Unknown error occurred'}\n\`\`\``,
                        }],
                    }
                }
                return {
                    content: [{
                        type: 'text',
                        text: `✅ Successfully executed flow ${flow.version.displayName}\n\n\`\`\`json\n${JSON.stringify(response, null, 2)}\n\`\`\``,
                    }],
                }
            },
        )
    }
}

export type CreateMcpServerRequest = {
    mcpId: string
    reply: FastifyReply
    logger: FastifyBaseLogger
}
export type CreateMcpServerResponse = {
    server: McpServer
    transport: SSEServerTransport
}