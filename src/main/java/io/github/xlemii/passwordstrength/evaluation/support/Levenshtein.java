package io.github.xlemii.passwordstrength.evaluation.support;

/**
 * Minimal Levenshtein edit distance. Implemented here instead of pulling in
 * commons-text: it is ~20 lines, and keeping the dependency tree small
 * reduces supply-chain surface for a security-facing service.
 */
public final class Levenshtein {

    private Levenshtein() {
    }

    /**
     * @return similarity in the range [0, 1]; 1 means the strings are equal
     */
    public static double similarity(String left, String right) {
        int maxLength = Math.max(left.length(), right.length());
        if (maxLength == 0) {
            return 1.0;
        }
        return 1.0 - (double) distance(left, right) / maxLength;
    }

    public static int distance(String left, String right) {
        int[] previous = new int[right.length() + 1];
        int[] current = new int[right.length() + 1];

        for (int j = 0; j <= right.length(); j++) {
            previous[j] = j;
        }
        for (int i = 1; i <= left.length(); i++) {
            current[0] = i;
            for (int j = 1; j <= right.length(); j++) {
                int substitutionCost = left.charAt(i - 1) == right.charAt(j - 1) ? 0 : 1;
                current[j] = Math.min(
                        Math.min(current[j - 1] + 1, previous[j] + 1),
                        previous[j - 1] + substitutionCost);
            }
            int[] swap = previous;
            previous = current;
            current = swap;
        }
        return previous[right.length()];
    }
}
