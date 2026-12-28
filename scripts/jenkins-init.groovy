// Prepares the Jenkins of pipelines-e2e.sh: one administrator, and the two
// credentials that the examples in examples/jenkins need. Only for this test.
import com.cloudbees.plugins.credentials.CredentialsScope
import com.cloudbees.plugins.credentials.SecretBytes
import com.cloudbees.plugins.credentials.SystemCredentialsProvider
import hudson.security.FullControlOnceLoggedInAuthorizationStrategy
import hudson.security.HudsonPrivateSecurityRealm
import hudson.util.Secret
import io.jenkins.plugins.oidc_provider.IdTokenStringCredentials
import jenkins.model.Jenkins
import jenkins.model.JenkinsLocationConfiguration
import org.jenkinsci.plugins.plaincredentials.impl.FileCredentialsImpl
import org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl

def secrets = new File('/run/test')
def jenkins = Jenkins.get()

def people = new HudsonPrivateSecurityRealm(false)
people.createAccount('admin', new File(secrets, 'admin').text)
jenkins.securityRealm = people
def rights = new FullControlOnceLoggedInAuthorizationStrategy()
rights.allowAnonymousRead = false
jenkins.authorizationStrategy = rights

// Tokens name the address of Jenkins, so it is set as in a real installation, with https.
def location = JenkinsLocationConfiguration.get()
location.url = new File(secrets, 'address').text
location.save()

def store = SystemCredentialsProvider.instance
store.credentials.add(new StringCredentialsImpl(CredentialsScope.GLOBAL, 'ucg-key', '', Secret.fromString(new File(secrets, 'key').text)))
store.credentials.add(new FileCredentialsImpl(CredentialsScope.GLOBAL, 'ucg-ca', '', 'ca.crt', SecretBytes.fromBytes(new File(secrets, 'ca.crt').bytes)))
def identity = new IdTokenStringCredentials(CredentialsScope.GLOBAL, 'ucg-oidc', '')
identity.audience = new File(secrets, 'audience').text
store.credentials.add(identity)
store.save()
jenkins.save()
