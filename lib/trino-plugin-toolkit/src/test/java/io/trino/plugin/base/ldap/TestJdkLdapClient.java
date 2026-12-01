/*
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.trino.plugin.base.ldap;

import com.google.common.collect.ImmutableList;
import io.trino.spi.classloader.ThreadContextClassLoader;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.naming.CommunicationException;

import java.io.IOException;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.ServerSocket;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;

import static java.lang.ClassLoader.getPlatformClassLoader;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

final class TestJdkLdapClient
{
    @Test
    void testSslWithForeignContextClassLoader(@TempDir Path tempDir)
            throws Exception
    {
        JdkLdapClient client = new JdkLdapClient(new LdapClientConfig()
                .setLdapUrl("ldaps://localhost:" + findUnusedPort())
                .setTrustStorePath(createEmptyTrustStore(tempDir.resolve("truststore.p12")).toFile())
                .setTruststorePassword("password"));

        // A group provider is called with the server class loader as the thread context class loader,
        // and the server class loader has its own copy of LdapSslSocketFactory and of Guava, which it uses
        try (URLClassLoader classLoader = new URLClassLoader(
                new URL[] {codeSource(LdapSslSocketFactory.class), codeSource(ImmutableList.class)},
                getPlatformClassLoader());
                ThreadContextClassLoader _ = new ThreadContextClassLoader(classLoader)) {
            assertThat(classLoader.loadClass(LdapSslSocketFactory.class.getName()))
                    .isNotSameAs(LdapSslSocketFactory.class);

            // Nothing listens on the port, so a refused connection shows that the SSL socket factory was set
            // up, instead of failing with "SSLContext was not set"
            assertThatThrownBy(() -> client.processLdapContext("cn=user", "password", _ -> null))
                    .isInstanceOf(CommunicationException.class)
                    .hasRootCauseInstanceOf(ConnectException.class);
        }
    }

    // The connection is refused before the TLS handshake, so the trust store does not need any certificates
    private static Path createEmptyTrustStore(Path path)
            throws IOException, GeneralSecurityException
    {
        KeyStore trustStore = KeyStore.getInstance("PKCS12");
        trustStore.load(null, null);
        try (OutputStream output = Files.newOutputStream(path)) {
            trustStore.store(output, "password".toCharArray());
        }
        return path;
    }

    private static URL codeSource(Class<?> clazz)
    {
        return clazz.getProtectionDomain().getCodeSource().getLocation();
    }

    private static int findUnusedPort()
            throws IOException
    {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }
}
