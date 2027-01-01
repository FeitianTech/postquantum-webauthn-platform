import {
    normaliseCertificateEntryForModal,
    partitionCertificateEntries,
} from '../certificates/core.js';
import {
    removeKeysCaseInsensitive,
    removeKeysFromObject,
    sanitizeParsedCertificateDetails,
    stripCertificateCollections,
    stripSignatureFormatting,
} from './sanitize.js';
import {cloneJson} from '../../shared/json.js';

const PUBLIC_KEY_SPELLINGS = ['publicKeyHex', 'publicKeyHexLines', 'publicKeyBase64'];

// One certificate of the x5c chain as the view shows it: its number, its
// sanitised details, its parser's error; null when nothing is known of it. A
// certificate known only by its summary goes to `summariesOnly`.
function chainEntry(index, certificate, summariesOnly) {
    const parsedDetails = normaliseCertificateEntryForModal(certificate)?.parsedX5c;
    if (!parsedDetails) {
        return null;
    }

    const sanitizedDetails = sanitizeParsedCertificateDetails(parsedDetails);
    const summaryText = typeof parsedDetails.summary === 'string'
        ? parsedDetails.summary.trim()
        : '';
    const errorText = typeof parsedDetails.error === 'string'
        ? parsedDetails.error.trim()
        : '';

    const hasDetails = sanitizedDetails && Object.keys(sanitizedDetails).length > 0;
    if (!hasDetails && !summaryText && !errorText) {
        return null;
    }

    /** @type {Record<string, any>} */
    const entry = {
        certificateIndex: index + 1,
    };

    if (hasDetails) {
        entry.details = sanitizedDetails;
    }

    if (summaryText && !hasDetails) {
        summariesOnly.push({ entry, summaryText });
    }

    if (errorText) {
        entry.error = errorText;
    }
    return entry;
}

// The attestation statement as the view shows it: each entry of its x5c from its
// place in the decoder's answer, what is no certificate as sent, the raw and
// formatting keys left out. A snapshot keeps no entry, and earlier versions'
// answers held one alone: there the chain is the certificates the view knows.
function sanitisedStatement(attStmt, shownCertificates, summariesOnly) {
    const attStmtClone = { ...attStmt };
    const sent = Array.isArray(attStmtClone.x5c) ? attStmtClone.x5c : [];
    const whole = !shownCertificates.length || (sent.length > 1 && sent.some(entry => entry?.parsedX5c));
    const chain = (whole
        ? sent.map((entry, index) => chainEntry(index, entry, summariesOnly) ?? entry)
        : shownCertificates.map(({ entry }, index) => chainEntry(index, entry, summariesOnly))
    ).filter(entry => entry !== null);

    if (chain.length) {
        attStmtClone.x5c = chain;
    } else {
        delete attStmtClone.x5c;
    }

    delete attStmtClone.x5cParseErrors;

    stripCertificateCollections(attStmtClone);
    removeKeysCaseInsensitive(attStmtClone, PUBLIC_KEY_SPELLINGS);
    stripSignatureFormatting(attStmtClone);
    return attStmtClone;
}

// The object with `fmt` first: the format given, else its own.
function withFormatFirst(cloned, attestationFormatRaw) {
    let formatValue = typeof attestationFormatRaw === 'string' ? attestationFormatRaw.trim() : '';
    if (!formatValue && typeof cloned.fmt === 'string') {
        formatValue = cloned.fmt;
    }
    if (Object.hasOwn(cloned, 'fmt')) {
        delete cloned.fmt;
    }

    /** @type {Record<string, any>} */
    const ordered = {};
    if (formatValue) {
        ordered.fmt = formatValue;
    }

    Object.keys(cloned).forEach(key => {
        ordered[key] = cloned[key];
    });

    return ordered;
}

// The attestation object as the registration view shows it: `fmt` first, each
// x5c certificate replaced by what the view knows of it (`certificates`, its
// registration state's), the raw and formatting keys left out.
export function sanitiseAttestationObjectForDisplay(attestationObject, attestationFormatRaw, certificates) {
    const cloned = cloneJson(attestationObject || null);
    if (!cloned || typeof cloned !== 'object') {
        const formatValue = typeof attestationFormatRaw === 'string' ? attestationFormatRaw.trim() : '';
        if (!formatValue) {
            return null;
        }
        return { fmt: formatValue };
    }

    const certificatesAll = Array.isArray(certificates) ? certificates : [];
    // A certificate known only by its summary shows that summary; it is put
    // back once the object's own summaries are stripped below.
    const summariesOnly = [];
    const { valid: certificateInfos, failures: parseFailureInfos } = partitionCertificateEntries(certificatesAll);
    const shownCertificates = certificateInfos.length
        ? certificateInfos
        : parseFailureInfos;

    if (cloned.attStmt && typeof cloned.attStmt === 'object') {
        cloned.attStmt = sanitisedStatement(cloned.attStmt, shownCertificates, summariesOnly);
    }

    stripCertificateCollections(cloned);
    removeKeysFromObject(cloned, ['summary', 'raw']);
    summariesOnly.forEach(({ entry, summaryText }) => {
        entry.summary = summaryText;
    });
    removeKeysCaseInsensitive(cloned, PUBLIC_KEY_SPELLINGS);
    stripSignatureFormatting(cloned);

    return withFormatFirst(cloned, attestationFormatRaw);
}
