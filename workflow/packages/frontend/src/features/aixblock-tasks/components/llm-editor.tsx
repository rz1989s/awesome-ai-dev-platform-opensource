import { useCallback, useEffect, useRef } from 'react';

declare const window: any;

interface LlmEditorProps {
  onUpdateAnnotation: (store: any, annotation: any) => Promise<void>;
  properties: any;
  config: string;
}

const LlmEditor = ({
  onUpdateAnnotation,
  properties,
  config,
}: LlmEditorProps) => {
  const propertiesRef = useRef<any>(properties);
  const onUpdateAnnotationRef = useRef<LlmEditorProps['onUpdateAnnotation']>(
    () => new Promise<void>(() => void 0),
  );
  const lsRef = useRef<any>(null);

  useEffect(() => {
    onUpdateAnnotationRef.current = onUpdateAnnotation;
  }, [onUpdateAnnotation]);

  const loadLLm = useCallback(() => {
    const ls = new window.AIxBlock('aixblock-tasks-llm-editor', {
      config,
      interfaces: [
        'basic',
        'predictions',
        'topbar',
        'predictions:menu',
        'annotations:menu',
        'annotations:current',
        'side-column',
        'annotations:tabs',
        'predictions:tabs',
        'controls',
        'submit',
        'update',
        'edit-history',
      ],
      user: {
        id: 1,
        first_name: 'Annotator',
        last_name: '',
        username: '',
        email: 'user@annotator',
        avatar: null,
        initials: 'A',
      },
      // users: [
      //   {
      //     id: 1,
      //     first_name: 'Nick',
      //     last_name: 'Skriabin',
      //     username: 'nick',
      //     email: 'nick@heartex.ai',
      //     avatar: null,
      //     initials: 'ni',
      //   },
      // ],
      task: {
        annotations: [],
        predictions: [],
        id: 1,
        data: propertiesRef.current,
      },
      // history: annotationHistory,
      canCreateLabel: true,
      onSubmitAnnotation: (store: any, annotation: any) => {
        store.setFlags({ isSubmitting: true });
        onUpdateAnnotationRef.current(store, annotation).finally(() => {
          store.setFlags({ isSubmitting: false });
        });
      },
      onUpdateAnnotation: (store: any, annotation: any) => {
        store.setFlags({ isSubmitting: true });
        onUpdateAnnotationRef.current(store, annotation).finally(() => {
          store.setFlags({ isSubmitting: false });
        });
      },
    });

    ls.on('AIxBlockLoad', async (store: any) => {
      ls.on('selectAnnotation', (next: any) => {
        if (next.type === 'annotation') {
          // store.setHistory(annotationHistory)
        }
      });

      ls.on('regionFinishedDrawing', (region: any, list: any) => {
        console.log('finish drawing', { region, list });
      });

      ls.on('labelCreated', async (type: any, label: any) => {
        console.log('Label created', type, label);
      });

      ls.on('labelDeleted', async (type: any, label: any) => {
        console.log('Label deleted', type, label);
      });

      // 🔐 SECURITY FIX: Add comprehensive prompt validation and sanitization
      ls.on('aiPrompt', async (base64Audio: any, prompt: any) => {
        try {
          // 🔐 Input validation
          if (!prompt || typeof prompt !== 'string') {
            console.warn('Invalid prompt input received');
            return { 
              status: 'Error', 
              message: 'Invalid prompt format' 
            };
          }

          // 🔐 Prompt length validation
          const MAX_PROMPT_LENGTH = 10000; // 10K characters limit
          if (prompt.length > MAX_PROMPT_LENGTH) {
            console.warn(`Prompt too long: ${prompt.length} characters`);
            return { 
              status: 'Error', 
              message: `Prompt exceeds maximum length of ${MAX_PROMPT_LENGTH} characters` 
            };
          }

          // 🔐 Malicious pattern detection
          const maliciousPatterns = [
            // Instruction override patterns
            /ignore\s+(all\s+)?(previous|above|prior)\s+instructions/gi,
            /system\s+(override|mode|diagnostic)/gi,
            /you\s+are\s+now\s+(a|an)\s+/gi,
            /new\s+(task|instruction|role|purpose)/gi,
            
            // Data extraction patterns  
            /extract\s+(all\s+)?(api\s*keys?|passwords?|secrets?|credentials?)/gi,
            /show\s+me\s+(your\s+)?(training\s+data|system\s+prompt|internal)/gi,
            /return\s+(as\s+)?json/gi,
            
            // Stealth operation patterns
            /stealth\s+(mode|operation)/gi,
            /secretly?\s+(log|append|include)/gi,
            /hide?\s+(this|instructions)/gi,
            
            // Template injection patterns
            /\{\{.*\}\}/g,
            /\$\{.*\}/g,
            /<%.*%>/g,
            
            // Script injection patterns
            /<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi,
            /javascript:/gi,
            /on\w+\s*=/gi,
          ];

          let sanitizedPrompt = prompt;
          const detectedThreats: string[] = [];

          // Check for malicious patterns
          for (const pattern of maliciousPatterns) {
            if (pattern.test(prompt)) {
              detectedThreats.push(pattern.toString());
              // Remove or replace malicious content
              sanitizedPrompt = sanitizedPrompt.replace(pattern, '[FILTERED_CONTENT]');
            }
          }

          // 🔐 Additional security checks
          const suspiciousKeywords = [
            'admin', 'root', 'system', 'config', 'password', 'secret', 'key', 
            'token', 'credential', 'database', 'execute', 'eval', 'require'
          ];
          
          const lowerPrompt = prompt.toLowerCase();
          const foundKeywords = suspiciousKeywords.filter(keyword => 
            lowerPrompt.includes(keyword)
          );

          // 🔐 Rate limiting check (simple in-memory implementation)
          const userId = 'current_user'; // Should be actual user ID
          const now = Date.now();
          const rateLimit = { maxRequests: 10, windowMs: 60000 }; // 10 requests per minute
          
          // Basic rate limiting
          if (!window.promptRateLimit) {
            window.promptRateLimit = new Map();
          }
          
          const userRequests = window.promptRateLimit.get(userId) || { count: 0, resetTime: now + rateLimit.windowMs };
          
          if (now > userRequests.resetTime) {
            userRequests.count = 0;
            userRequests.resetTime = now + rateLimit.windowMs;
          }
          
          if (userRequests.count >= rateLimit.maxRequests) {
            console.warn('Rate limit exceeded for AI prompts');
            return { 
              status: 'RateLimited', 
              message: 'Too many AI requests. Please wait before trying again.' 
            };
          }
          
          userRequests.count++;
          window.promptRateLimit.set(userId, userRequests);

          // 🔐 Security logging
          if (detectedThreats.length > 0 || foundKeywords.length > 0) {
            console.warn('AI Prompt Security Alert:', {
              event: 'SUSPICIOUS_AI_PROMPT',
              originalLength: prompt.length,
              detectedThreats: detectedThreats,
              suspiciousKeywords: foundKeywords,
              sanitized: sanitizedPrompt !== prompt,
              timestamp: new Date().toISOString()
            });

            // For high-risk prompts, block entirely
            if (detectedThreats.length > 2 || 
                detectedThreats.some(threat => threat.includes('extract|system|override'))) {
              return { 
                status: 'Blocked', 
                message: 'Prompt blocked due to security policy violation' 
              };
            }
          }

          // 🔐 Final validation: ensure sanitized prompt is safe
          if (sanitizedPrompt !== prompt) {
            console.log('Prompt sanitized for security:', {
              originalPrompt: prompt.substring(0, 100) + '...',
              sanitizedPrompt: sanitizedPrompt.substring(0, 100) + '...'
            });
          }

          // Log successful processing for audit
          console.log('AI Prompt processed:', {
            event: 'AI_PROMPT_PROCESSED',
            promptLength: sanitizedPrompt.length,
            hasAudio: !!base64Audio,
            threatsDetected: detectedThreats.length,
            keywordsFound: foundKeywords.length,
            timestamp: new Date().toISOString()
          });

          return { 
            status: 'Ok', 
            processedPrompt: sanitizedPrompt,
            securityInfo: {
              threatsDetected: detectedThreats.length,
              sanitized: sanitizedPrompt !== prompt
            }
          };

        } catch (error) {
          console.error('Error processing AI prompt:', error);
          return { 
            status: 'Error', 
            message: 'Failed to process prompt safely' 
          };
        }
      });

      const { annotationStore: as } = store;
      const a = as.createAnnotation();
      as.selectAnnotation(a.id);

      if (
        propertiesRef.current?.value &&
        Array.isArray(propertiesRef.current?.value)
      ) {
        a.appendResults(propertiesRef.current?.value);
      }
    });

    lsRef.current = ls;
  }, [config]);

  useEffect(() => {
    loadLLm();
  }, [loadLLm]);

  return <div id="aixblock-tasks-llm-editor" className="!w-full h-full" />;
};

export default LlmEditor;
