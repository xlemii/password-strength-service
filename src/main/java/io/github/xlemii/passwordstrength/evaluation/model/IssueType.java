package io.github.xlemii.passwordstrength.evaluation.model;

/**
 * Machine-readable codes for every weakness the evaluation can detect.
 * Exposed in the API response so clients can react programmatically
 * without parsing human-readable messages.
 */
public enum IssueType {

    TOO_SHORT,
    NO_LOWERCASE,
    NO_UPPERCASE,
    NO_DIGIT,
    NO_SPECIAL_CHARACTER,
    REPEATED_CHARACTERS,
    SEQUENTIAL_CHARACTERS,
    KEYBOARD_SEQUENCE,
    COMMON_PASSWORD,
    DICTIONARY_WORD,
    CONTAINS_USERNAME,
    CONTAINS_EMAIL_LOCAL_PART,
    SIMILAR_TO_USERNAME,
    SIMILAR_TO_EMAIL,
    LOW_ENTROPY
}
