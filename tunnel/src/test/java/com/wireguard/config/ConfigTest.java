/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.config;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashSet;
import java.util.Objects;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class ConfigTest {

    @Test(expected = BadConfigException.class)
    public void invalid_config_throws() throws IOException, BadConfigException {
        try (final InputStream is = Objects.requireNonNull(getClass().getClassLoader()).getResourceAsStream("broken.conf")) {
            Config.parse(is);
        }
    }

    @Test
    public void valid_config_parses_correctly() throws IOException, ParseException {
        Config config = null;
        final Collection<InetNetwork> expectedAllowedIps = new HashSet<>(Arrays.asList(InetNetwork.parse("0.0.0.0/0"), InetNetwork.parse("::0/0")));
        try (final InputStream is = Objects.requireNonNull(getClass().getClassLoader()).getResourceAsStream("working.conf")) {
            config = Config.parse(is);
        } catch (final BadConfigException e) {
            fail("'working.conf' should never fail to parse");
        }
        assertNotNull("config cannot be null after parsing", config);
        assertTrue(
                "No applications should be excluded by default",
                config.getInterface().getExcludedApplications().isEmpty()
        );
        assertEquals("Test config has exactly one peer", 1, config.getPeers().size());
        assertEquals("Test config's allowed IPs are 0.0.0.0/0 and ::0/0", config.getPeers().get(0).getAllowedIps(), expectedAllowedIps);
        assertEquals("Test config has one DNS server", 1, config.getInterface().getDnsServers().size());
    }

    @Test
    public void warp_and_amnezia_config_parses_and_roundtrips() throws IOException, BadConfigException {
        final String configText = String.join("\n",
                "[Interface]",
                "PrivateKey = TFlmmEUC7V7VtiDYLKsbP5rySTKLIZq1yn8lMqK83wo=",
                "Address = 172.16.0.2/32",
                "DNS = 1.1.1.1",
                "MTU = 1280",
                "Jc = 3",
                "Jmin = 50",
                "Jmax = 1000",
                "S1 = 15",
                "S2 = 16",
                "S3 = 0",
                "S4 = 0",
                "H1 = 1123615445",
                "H2 = 1455708525",
                "H3 = 1923390209",
                "H4 = 4294967295",
                "I1 = <b 0x0a0b>",
                "",
                "[Peer]",
                "PublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                "AllowedIPs = 0.0.0.0/0",
                "Endpoint = engage.cloudflareclient.com:2408",
                "Reserved = 1, 2, 3");
        final Config parsed = Config.parse(new ByteArrayInputStream(configText.getBytes(StandardCharsets.UTF_8)));
        assertEquals(Arrays.asList(1, 2, 3), parsed.getPeers().get(0).getReserved());
        assertEquals(12, parsed.getInterface().getAmneziaSettings().size());
        assertEquals("4294967295", parsed.getInterface().getAmneziaSettings().get("H4"));
        assertEquals("<b 0x0a0b>", parsed.getInterface().getAmneziaSettings().get("I1"));
        final String quick = parsed.toWgQuickString();
        final Config reparsed = Config.parse(new ByteArrayInputStream(quick.getBytes(StandardCharsets.UTF_8)));
        assertEquals(quick, reparsed.toWgQuickString());
        final String userspace = parsed.toWgUserspaceString();
        assertTrue(userspace.contains("reserved=1, 2, 3"));
        assertTrue(userspace.contains("s3=0"));
        assertTrue(userspace.contains("i1=<b 0x0a0b>"));
    }
}
