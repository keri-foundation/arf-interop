rootProject.name = "eu-oracle"

dependencyResolutionManagement {
    repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
    repositories {
        // Maven Central only. The EU library publishes there, and one repository is one supply
        // chain to reason about -- the same call bakobo/mdoc-interop makes in its settings file.
        mavenCentral()
    }
}
