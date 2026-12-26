/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.backend;

import androidx.annotation.Nullable;

import java.util.HashMap;
import java.util.Map;

/**
 * Holds the latest human-readable status line for each running tunnel (published by a
 * {@link Backend} while the tunnel is up) and notifies a UI subscriber about updates.
 *
 * <p>The status line is a compact, localized summary such as handshake age, transferred
 * bytes or a MASQUE session state, intended for direct display under the tunnel name.</p>
 */
public final class TunnelStatus {
    /**
     * Callback invoked (on the publisher's thread) whenever the status of a subscribed
     * tunnel changes. {@code status} is {@code null} when the tunnel went down.
     */
    public interface Subscriber {
        void onTunnelStatus(@Nullable String status);
    }

    private static final Map<String, String> statuses = new HashMap<>();
    private static final Map<String, Subscriber> subscribers = new HashMap<>();

    private TunnelStatus() { }

    /** Publish the current status of {@code tunnelName} and notify its subscriber. */
    public static synchronized void publish(final String tunnelName, final String status) {
        statuses.put(tunnelName, status);
        final Subscriber subscriber = subscribers.get(tunnelName);
        if (subscriber != null)
            subscriber.onTunnelStatus(status);
    }

    /** Drop the status of {@code tunnelName} (tunnel went down) and notify its subscriber. */
    public static synchronized void clear(final String tunnelName) {
        if (statuses.remove(tunnelName) == null)
            return;
        final Subscriber subscriber = subscribers.get(tunnelName);
        if (subscriber != null)
            subscriber.onTunnelStatus(null);
    }

    /** Subscribe to status updates of {@code tunnelName}, replaying the last known status. */
    public static synchronized void subscribe(final String tunnelName, final Subscriber subscriber) {
        subscribers.put(tunnelName, subscriber);
        final String status = statuses.get(tunnelName);
        if (status != null)
            subscriber.onTunnelStatus(status);
    }

    /** Remove the subscriber of {@code tunnelName} (e.g. when the tunnel is deleted). */
    public static synchronized void unsubscribe(final String tunnelName) {
        subscribers.remove(tunnelName);
    }
}
