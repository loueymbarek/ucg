// Prepares the Jenkins of pipelines-e2e.sh: one administrator, and the two
// credentials that examples/jenkins/Jenkinsfile needs. Only for this test.
import com.cloudbees.plugins.credentials.CredentialsScope
import com.cloudbees.plugins.credentials.SecretBytes
import com.cloudbees.plugins.credentials.SystemCredentialsProvider
import hudson.security.FullControlOnceLoggedInAuthorizationStrategy
import hudson.security.HudsonPrivateSecurityRealm
import hudson.util.Secret
import jenkins.model.Jenkins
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

def store = SystemCredentialsProvider.instance
store.credentials.add(new StringCredentialsImpl(CredentialsScope.GLOBAL, 'ucg-key', '', Secret.fromString(new File(secrets, 'key').text)))
store.credentials.add(new FileCredentialsImpl(CredentialsScope.GLOBAL, 'ucg-ca', '', 'ca.crt', SecretBytes.fromBytes(new File(secrets, 'ca.crt').bytes)))
store.save()
jenkins.save()
