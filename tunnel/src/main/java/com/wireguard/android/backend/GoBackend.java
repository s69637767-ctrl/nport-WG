/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.backend;

import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.system.OsConstants;
import android.text.format.DateUtils;
import android.util.Log;
import android.widget.Toast;

import com.wireguard.android.backend.BackendException.Reason;
import com.wireguard.android.backend.Tunnel.State;
import com.wireguard.android.tunnel.R;
import com.wireguard.android.util.SharedLibraryLoader;
import com.wireguard.config.Config;
import com.wireguard.config.InetEndpoint;
import com.wireguard.config.InetNetwork;
import com.wireguard.config.Peer;
import com.wireguard.crypto.Key;
import com.wireguard.crypto.KeyFormatException;
import com.wireguard.util.NonNullForAll;

import java.net.InetAddress;
import java.util.Collections;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import androidx.annotation.Nullable;
import androidx.collection.ArraySet;

/**
 * Implementation of {@link Backend} that uses the wireguard-go userspace implementation to provide
 * WireGuard tunnels.
 */
@NonNullForAll
public final class GoBackend implements Backend {
    private static final int DNS_RESOLUTION_RETRIES = 10;
    private static final String TAG = "WireGuard/GoBackend";
    private static final long HANDSHAKE_WATCHDOG_MS = 20_000;
    @Nullable private static AlwaysOnCallback alwaysOnCallback;
    private static CompletableFuture<VpnService> vpnService = new CompletableFuture<>();
    private final Context context;
    @Nullable private Config currentConfig;
    @Nullable private Tunnel currentTunnel;
    private int currentTunnelHandle = -1;
    private final Handler watchdogHandler = new Handler(Looper.getMainLooper());
    @Nullable private volatile Tunnel watchdogTunnel;
    private final Runnable watchdogRunnable;
    private static final long STATUS_UPDATE_MS = 5_000;
    private int statusUpdateHandle = Integer.MIN_VALUE;
    @Nullable private String statusUpdateTunnelName;
    @Nullable private Runnable statusUpdateRunnable;

    /**
     * Public constructor for GoBackend.
     *
     * @param context An Android {@link Context}
     */
    public GoBackend(final Context context) {
        SharedLibraryLoader.loadSharedLibrary(context, "wg-go");
        this.context = context;
        this.watchdogRunnable = () -> {
            final Tunnel tunnel = watchdogTunnel;
            watchdogTunnel = null;
            if (tunnel == null)
                return;
            new Thread(() -> {
                if (tunnel != currentTunnel || currentTunnelHandle == -1)
                    return;
                final int handle = currentTunnelHandle;
                final String dump = wgGetConfig(handle);
                if (dump != null && hasCompletedHandshake(dump))
                    return;
                // Read the MASQUE status before tearing the session down.
                String masqueStatus = null;
                if (handle < 0)
                    masqueStatus = wgMasqueStatus(handle);
                Log.w(TAG, "No handshake after " + HANDSHAKE_WATCHDOG_MS / 1000 + "s, disabling tunnel");
                try {
                    setState(tunnel, State.DOWN, null);
                } catch (final Exception e) {
                    Log.e(TAG, "Failed to disable tunnel after handshake timeout", e);
                    return;
                }
                String message = context.getString(R.string.tunnel_handshake_timeout);
                if (masqueStatus != null && !masqueStatus.isEmpty() && !"no session".equals(masqueStatus))
                    message = message + "\n" + masqueStatus;
                final String toastText = message;
                watchdogHandler.post(() -> Toast.makeText(context, toastText,
                        Toast.LENGTH_LONG).show());
            }, "HandshakeWatchdog").start();
        };
    }

    /**
     * Set a {@link AlwaysOnCallback} to be invoked when {@link VpnService} is started by the
     * system's Always-On VPN mode.
     *
     * @param cb Callback to be invoked
     */
    public static void setAlwaysOnCallback(final AlwaysOnCallback cb) {
        alwaysOnCallback = cb;
    }

    @Nullable private static native String wgGetConfig(int handle);

    private static native int wgGetSocketV4(int handle);

    private static native int wgGetSocketV6(int handle);

    private static native void wgTurnOff(int handle);

    private static native int wgTurnOn(String ifName, int tunFd, String settings);

    private static native String wgVersion();

    private static native void wgStart(int handle);

    @Nullable private static native String wgMasqueStatus(int handle);

    @Nullable private static native String wgMasqueRegister();

    /**
     * Registers a fresh WARP account for MASQUE mode and returns the config as
     * JSON, or {@code null} on failure. Requires the native library to be
     * loaded, i.e. a {@link GoBackend} instance must already exist.
     */
    @Nullable
    public static String masqueRegister() {
        return wgMasqueRegister();
    }

    /**
     * Method to get the names of running tunnels.
     *
     * @return A set of string values denoting names of running tunnels.
     */
    @Override
    public Set<String> getRunningTunnelNames() {
        if (currentTunnel != null) {
            final Set<String> runningTunnels = new ArraySet<>();
            runningTunnels.add(currentTunnel.getName());
            return runningTunnels;
        }
        return Collections.emptySet();
    }

    /**
     * Get the associated {@link State} for a given {@link Tunnel}.
     *
     * @param tunnel The tunnel to examine the state of.
     * @return {@link State} associated with the given tunnel.
     */
    @Override
    public State getState(final Tunnel tunnel) {
        return currentTunnel == tunnel ? State.UP : State.DOWN;
    }

    /**
     * Get the associated {@link Statistics} for a given {@link Tunnel}.
     *
     * @param tunnel The tunnel to retrieve statistics for.
     * @return {@link Statistics} associated with the given tunnel.
     */
    @Override
    public Statistics getStatistics(final Tunnel tunnel) {
        final Statistics stats = new Statistics();
        if (tunnel != currentTunnel || currentTunnelHandle == -1)
            return stats;
        final String config = wgGetConfig(currentTunnelHandle);
        if (config == null)
            return stats;
        Key key = null;
        long rx = 0;
        long tx = 0;
        long latestHandshakeMSec = 0;
        for (final String line : config.split("\\n")) {
            if (line.startsWith("public_key=")) {
                if (key != null)
                    stats.add(key, rx, tx, latestHandshakeMSec);
                rx = 0;
                tx = 0;
                latestHandshakeMSec = 0;
                try {
                    key = Key.fromHex(line.substring(11));
                } catch (final KeyFormatException ignored) {
                    key = null;
                }
            } else if (line.startsWith("rx_bytes=")) {
                if (key == null)
                    continue;
                try {
                    rx = Long.parseLong(line.substring(9));
                } catch (final NumberFormatException ignored) {
                    rx = 0;
                }
            } else if (line.startsWith("tx_bytes=")) {
                if (key == null)
                    continue;
                try {
                    tx = Long.parseLong(line.substring(9));
                } catch (final NumberFormatException ignored) {
                    tx = 0;
                }
            } else if (line.startsWith("last_handshake_time_sec=")) {
                if (key == null)
                    continue;
                try {
                    latestHandshakeMSec += Long.parseLong(line.substring(24)) * 1000;
                } catch (final NumberFormatException ignored) {
                    latestHandshakeMSec = 0;
                }
            } else if (line.startsWith("last_handshake_time_nsec=")) {
                if (key == null)
                    continue;
                try {
                    latestHandshakeMSec += Long.parseLong(line.substring(25)) / 1000000;
                } catch (final NumberFormatException ignored) {
                    latestHandshakeMSec = 0;
                }
            }
        }
        if (key != null)
            stats.add(key, rx, tx, latestHandshakeMSec);
        return stats;
    }

    /**
     * Get the version of the underlying wireguard-go library.
     *
     * @return {@link String} value of the version of the wireguard-go library.
     */
    @Override
    public String getVersion() {
        return wgVersion();
    }

    /**
     * Determines if the service is running in always-on VPN mode.
     * @return {@link boolean} whether the service is running in always-on VPN mode.
     */
    @Override
    public boolean isAlwaysOn() throws ExecutionException, InterruptedException, TimeoutException {
        return vpnService.get(0, TimeUnit.NANOSECONDS).isAlwaysOn();
    }

    /**
     * Determines if the service is running in always-on VPN lockdown mode.
     * @return {@link boolean} whether the service is running in always-on VPN lockdown mode.
     */
    @Override
    public boolean isLockdownEnabled() throws ExecutionException, InterruptedException, TimeoutException {
        return vpnService.get(0, TimeUnit.NANOSECONDS).isLockdownEnabled();
    }

    /**
     * Change the state of a given {@link Tunnel}, optionally applying a given {@link Config}.
     *
     * @param tunnel The tunnel to control the state of.
     * @param state  The new state for this tunnel. Must be {@code UP}, {@code DOWN}, or
     *               {@code TOGGLE}.
     * @param config The configuration for this tunnel, may be null if state is {@code DOWN}.
     * @return {@link State} of the tunnel after state changes are applied.
     * @throws Exception Exception raised while changing tunnel state.
     */
    @Override
    public State setState(final Tunnel tunnel, State state, @Nullable final Config config) throws Exception {
        final State originalState = getState(tunnel);

        if (state == State.TOGGLE)
            state = originalState == State.UP ? State.DOWN : State.UP;
        if (state == originalState && tunnel == currentTunnel && config == currentConfig)
            return originalState;
        if (state == State.UP) {
            final Config originalConfig = currentConfig;
            final Tunnel originalTunnel = currentTunnel;
            if (currentTunnel != null)
                setStateInternal(currentTunnel, null, State.DOWN);
            try {
                setStateInternal(tunnel, config, state);
            } catch (final Exception e) {
                if (originalTunnel != null)
                    setStateInternal(originalTunnel, originalConfig, State.UP);
                throw e;
            }
        } else if (state == State.DOWN && tunnel == currentTunnel) {
            setStateInternal(tunnel, null, State.DOWN);
        }
        return getState(tunnel);
    }

    private void setStateInternal(final Tunnel tunnel, @Nullable final Config config, final State state)
            throws Exception {
        Log.i(TAG, "Bringing tunnel " + tunnel.getName() + ' ' + state);

        if (state == State.UP) {
            if (config == null)
                throw new BackendException(Reason.TUNNEL_MISSING_CONFIG);

            if (VpnService.prepare(context) != null)
                throw new BackendException(Reason.VPN_NOT_AUTHORIZED);

            final VpnService service;
            if (!vpnService.isDone()) {
                Log.d(TAG, "Requesting to start VpnService");
                context.startService(new Intent(context, VpnService.class));
            }

            try {
                service = vpnService.get(2, TimeUnit.SECONDS);
            } catch (final TimeoutException e) {
                final Exception be = new BackendException(Reason.UNABLE_TO_START_VPN);
                be.initCause(e);
                throw be;
            }
            service.setOwner(this);

            if (currentTunnelHandle != -1) {
                Log.w(TAG, "Tunnel already up");
                return;
            }


            dnsRetry: for (int i = 0; i < DNS_RESOLUTION_RETRIES; ++i) {
                // Pre-resolve IPs so they're cached when building the userspace string
                for (final Peer peer : config.getPeers()) {
                    final InetEndpoint ep = peer.getEndpoint().orElse(null);
                    if (ep == null)
                        continue;
                    if (ep.getResolved().orElse(null) == null) {
                        if (i < DNS_RESOLUTION_RETRIES - 1) {
                            Log.w(TAG, "DNS host \"" + ep.getHost() + "\" failed to resolve; trying again");
                            Thread.sleep(1000);
                            continue dnsRetry;
                        } else
                            throw new BackendException(Reason.DNS_RESOLUTION_FAILURE, ep.getHost());
                    }
                }
                break;
            }

            // Build config
            final String goConfig = config.toWgUserspaceString();

            // Create the vpn tunnel with android API
            final VpnService.Builder builder = service.getBuilder();
            builder.setSession(tunnel.getName());

            for (final String excludedApplication : config.getInterface().getExcludedApplications())
                builder.addDisallowedApplication(excludedApplication);

            for (final String includedApplication : config.getInterface().getIncludedApplications())
                builder.addAllowedApplication(includedApplication);

            for (final InetNetwork addr : config.getInterface().getAddresses())
                builder.addAddress(addr.getAddress(), addr.getMask());

            for (final InetAddress addr : config.getInterface().getDnsServers())
                builder.addDnsServer(addr.getHostAddress());

            for (final String dnsSearchDomain : config.getInterface().getDnsSearchDomains())
                builder.addSearchDomain(dnsSearchDomain);

            boolean sawDefaultRoute = false;
            for (final Peer peer : config.getPeers()) {
                for (final InetNetwork addr : peer.getAllowedIps()) {
                    if (addr.getMask() == 0)
                        sawDefaultRoute = true;
                    builder.addRoute(addr.getAddress(), addr.getMask());
                }
            }

            // "Kill-switch" semantics
            if (!(sawDefaultRoute && config.getPeers().size() == 1)) {
                builder.allowFamily(OsConstants.AF_INET);
                builder.allowFamily(OsConstants.AF_INET6);
            }

            builder.setMtu(config.getInterface().getMtu().orElse(1280));

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
                builder.setMetered(false);
            service.setUnderlyingNetworks(null);

            builder.setBlocking(true);
            try (final ParcelFileDescriptor tun = builder.establish()) {
                if (tun == null)
                    throw new BackendException(Reason.TUN_CREATION_ERROR);
                Log.d(TAG, "Go backend " + wgVersion());
                currentTunnelHandle = wgTurnOn(tunnel.getName(), tun.detachFd(), goConfig);
            }
            // -1 is the failure sentinel; MASQUE handles are negative (<= -2).
            if (currentTunnelHandle == -1)
                throw new BackendException(Reason.GO_ACTIVATION_ERROR_CODE, currentTunnelHandle);

            currentTunnel = tunnel;
            currentConfig = config;

            final int socketFd4 = wgGetSocketV4(currentTunnelHandle);
            final int socketFd6 = wgGetSocketV6(currentTunnelHandle);
            final boolean protect4 = socketFd4 >= 0 && service.protect(socketFd4);
            final boolean protect6 = socketFd6 >= 0 && service.protect(socketFd6);
            final StringBuilder endpoints = new StringBuilder();
            for (final Peer peer : config.getPeers())
                endpoints.append(peer.getEndpoint().map(Object::toString).orElse("none")).append(' ');
            Log.i(TAG, "protect socket4=" + socketFd4 + "/" + protect4
                    + " socket6=" + socketFd6 + "/" + protect6
                    + " endpoints=" + endpoints.toString().trim());
            wgStart(currentTunnelHandle);
            scheduleTunnelStatusUpdates(currentTunnelHandle);
            scheduleHandshakeWatchdog(tunnel);
        } else {
            cancelHandshakeWatchdog();
            cancelTunnelStatusUpdates();
            if (currentTunnelHandle == -1) {
                Log.w(TAG, "Tunnel already down");
                return;
            }
            int handleToClose = currentTunnelHandle;
            currentTunnel = null;
            currentTunnelHandle = -1;
            currentConfig = null;
            wgTurnOff(handleToClose);
            try {
                vpnService.get(0, TimeUnit.NANOSECONDS).stopSelf();
            } catch (final TimeoutException ignored) { }
        }

        tunnel.onStateChange(state);
    }

    private static boolean hasCompletedHandshake(final String uapiDump) {
        for (final String line : uapiDump.split("\n")) {
            if (!line.startsWith("last_handshake_time_sec="))
                continue;
            try {
                if (Long.parseLong(line.substring("last_handshake_time_sec=".length())) > 0)
                    return true;
            } catch (final NumberFormatException ignored) { }
        }
        return false;
    }

    private void scheduleHandshakeWatchdog(final Tunnel tunnel) {
        cancelHandshakeWatchdog();
        watchdogTunnel = tunnel;
        watchdogHandler.postDelayed(watchdogRunnable, HANDSHAKE_WATCHDOG_MS);
    }

    /**
     * Publishes a status line every 5s while the tunnel is up: handshake age and byte
     * counters for WireGuard tunnels, session state for MASQUE. The line is emitted both
     * to logcat (Java INFO lines survive OEM log filtering that drops Go DEBUG output)
     * and to {@link TunnelStatus} for display under the tunnel name in the UI.
     */
    private void scheduleTunnelStatusUpdates(final int handle) {
        cancelTunnelStatusUpdates();
        statusUpdateHandle = handle;
        final Tunnel tunnel = currentTunnel;
        statusUpdateTunnelName = tunnel != null ? tunnel.getName() : null;
        statusUpdateRunnable = () -> {
            final int h = statusUpdateHandle;
            if (h == Integer.MIN_VALUE || h != currentTunnelHandle)
                return;
            final String line = buildStatusLine(h);
            if (line != null) {
                Log.i(TAG, "tunnel status: " + line);
                if (statusUpdateTunnelName != null)
                    TunnelStatus.publish(statusUpdateTunnelName, line);
            }
            watchdogHandler.postDelayed(statusUpdateRunnable, STATUS_UPDATE_MS);
        };
        watchdogHandler.postDelayed(statusUpdateRunnable, STATUS_UPDATE_MS);
    }

    private void cancelTunnelStatusUpdates() {
        if (statusUpdateRunnable != null)
            watchdogHandler.removeCallbacks(statusUpdateRunnable);
        statusUpdateHandle = Integer.MIN_VALUE;
        if (statusUpdateTunnelName != null) {
            TunnelStatus.clear(statusUpdateTunnelName);
            statusUpdateTunnelName = null;
        }
    }

    /** Builds the human-readable status line for the tunnel list. */
    @Nullable
    private String buildStatusLine(final int handle) {
        if (handle < 0) {
            final String status = wgMasqueStatus(handle);
            return status == null ? null : "MASQUE: " + status;
        }
        final String dump = wgGetConfig(handle);
        if (dump == null)
            return null;
        long handshakeSec = 0;
        long rx = 0;
        long tx = 0;
        for (final String line : dump.split("\n")) {
            try {
                if (line.startsWith("last_handshake_time_sec=")) {
                    final long sec = Long.parseLong(line.substring(24));
                    if (sec > handshakeSec)
                        handshakeSec = sec;
                } else if (line.startsWith("rx_bytes=")) {
                    rx += Long.parseLong(line.substring(9));
                } else if (line.startsWith("tx_bytes=")) {
                    tx += Long.parseLong(line.substring(10));
                }
            } catch (final NumberFormatException ignored) { }
        }
        final String handshake = handshakeSec <= 0
                ? context.getString(R.string.tunnel_status_no_handshake)
                : DateUtils.getRelativeTimeSpanString(handshakeSec * 1000L,
                        System.currentTimeMillis(), DateUtils.SECOND_IN_MILLIS,
                        DateUtils.FORMAT_ABBREV_RELATIVE).toString();
        return context.getString(R.string.tunnel_status_line, handshake,
                humanBytes(rx), humanBytes(tx));
    }

    private static String humanBytes(final long bytes) {
        if (bytes < 1024L)
            return bytes + " B";
        if (bytes < 1024L * 1024)
            return String.format(Locale.getDefault(), "%.0f KB", bytes / 1024.0);
        if (bytes < 1024L * 1024 * 1024)
            return String.format(Locale.getDefault(), "%.1f MB", bytes / 1048576.0);
        return String.format(Locale.getDefault(), "%.2f GB", bytes / 1073741824.0);
    }

    private void cancelHandshakeWatchdog() {
        watchdogTunnel = null;
        watchdogHandler.removeCallbacks(watchdogRunnable);
    }

    /**
     * Callback for {@link GoBackend} that is invoked when {@link VpnService} is started by the
     * system's Always-On VPN mode.
     */
    public interface AlwaysOnCallback {
        void alwaysOnTriggered();
    }

    /**
     * {@link android.net.VpnService} implementation for {@link GoBackend}
     */
    public static class VpnService extends android.net.VpnService {
        @Nullable private GoBackend owner;

        public Builder getBuilder() {
            return new Builder();
        }

        @Override
        public void onCreate() {
            vpnService.complete(this);
            super.onCreate();
        }

        @Override
        public void onDestroy() {
            Log.i(TAG, "VpnService destroyed, owner=" + (owner != null));
            if (owner != null) {
                final Tunnel tunnel = owner.currentTunnel;
                if (tunnel != null) {
                    if (owner.currentTunnelHandle != -1)
                        wgTurnOff(owner.currentTunnelHandle);
                    owner.currentTunnel = null;
                    owner.currentTunnelHandle = -1;
                    owner.currentConfig = null;
                    tunnel.onStateChange(State.DOWN);
                }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
                vpnService = vpnService.newIncompleteFuture();
            else
                vpnService = new CompletableFuture<>();
            super.onDestroy();
        }

        @Override
        public int onStartCommand(@Nullable final Intent intent, final int flags, final int startId) {
            vpnService.complete(this);
            if (intent == null || intent.getComponent() == null || !intent.getComponent().getPackageName().equals(getPackageName())) {
                Log.d(TAG, "Service started by Always-on VPN feature");
                if (alwaysOnCallback != null)
                    alwaysOnCallback.alwaysOnTriggered();
            }
            return super.onStartCommand(intent, flags, startId);
        }

        @Override
        public void onRevoke() {
            Log.i(TAG, "VPN revoked by system");
            super.onRevoke();
        }

        public void setOwner(final GoBackend owner) {
            this.owner = owner;
        }
    }
}
