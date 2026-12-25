import { useCallback, useRef, useState } from 'react';

import { useSavedCredentials } from '@/components/credentials/useSavedCredentials';
import { useToast } from '@/components/ui/Toast';
import type { CeremonyResultInput } from '@/logic/shared/ceremony-result.js';
import {
  advancedAuthenticatedMessage,
  advancedAuthenticationFailureText,
  authenticateAdvancedCredential,
} from '@/logic/advanced/authentication/ceremony.js';
import { ensureAuthenticationHintsAllowed } from '@/logic/advanced/hints.js';
import { updateAdvancedCredentialSignCount } from '@/logic/credentials/storage/local/advanced-credentials.js';

import type { AuthenticationRequest } from './useAuthenticationRequest';

// The Advanced tab's authentication, in the steps and words of
// advanced/authentication/ceremony.js: the editor's text is the request; progress in a
// line, the success as a toast, a failure in place until the next ceremony, the
// result panel with the signature counter and where the challenge came from.
// The counter the server saw is kept in this browser and the credential's row
// tinted, green for a success and red for the credential a refusal names; the
// random values are drawn again. There is no dialog after it. Assert Credential
// is busy meanwhile.
export function useAuthenticationCeremony(request: AuthenticationRequest) {
  const toast = useToast();
  const saved = useSavedCredentials();
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState<string | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [result, setResult] = useState<CeremonyResultInput | null>(null);
  // The browser's JSON of what it gave, whose parts the result opens in the Codec.
  const [response, setResponse] = useState<Record<string, unknown> | null>(null);
  const busy = useRef(false);
  const latest = useRef(request);
  latest.current = request;

  const assert = useCallback(async () => {
    if (busy.current) return;
    busy.current = true;
    setRunning(true);
    try {
      const { text, storedCredentials } = latest.current;
      // The two form values are read when the ceremony gets to them.
      const outcome = await authenticateAdvancedCredential(text, {
        ensureHints: (publicKey) => ensureAuthenticationHintsAllowed(publicKey, { storedCredentials }),
        hashAlgorithm: () => latest.current.settings.hashAlgorithm,
        onStart: () => {
          setFailure(null);
          setResult(null);
          setResponse(null);
        },
        onProgress: setProgress,
        onResponse: setResponse,
      });
      if (!outcome.authenticated) {
        if (outcome.failedCredentialId) saved.flashCredential(outcome.failedCredentialId, 'failure');
        if (outcome.result) setResult(outcome.result);
        setFailure(outcome.text);
        return;
      }

      const message = advancedAuthenticatedMessage(outcome.answer);
      toast({ tone: message.tone, message: message.text });
      setResult(outcome.result);
      const { authenticatedCredentialId, signCount } = outcome.answer;
      if (authenticatedCredentialId) {
        updateAdvancedCredentialSignCount(authenticatedCredentialId, typeof signCount === 'number' ? signCount : undefined);
        saved.flashCredential(authenticatedCredentialId, 'success');
        saved.refresh();
      }
      latest.current.redraw();
    } catch (error) {
      setFailure(advancedAuthenticationFailureText(error));
    } finally {
      busy.current = false;
      setRunning(false);
      setProgress(null);
    }
  }, [toast, saved]);

  return { running, progress, failure, result, response, assert };
}
