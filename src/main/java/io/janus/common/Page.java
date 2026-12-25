package io.janus.common;

import java.util.List;

public record Page<T>(List<T> items, int page, int size, long totalItems) {
    public static int clampSize(Integer size) {
        return size == null ? 50 : Math.max(1, Math.min(size, 200));
    }
}
