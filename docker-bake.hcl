variable "CI_CACHE" {
  default = ""
}

group "default" {
  targets = ["verify"]
}

group "verify" {
  targets = ["lint", "test", "runtime"]
}

target "_common" {
  dockerfile = "Dockerfile"
  context    = "."
}

target "lint" {
  inherits   = ["_common"]
  target     = "lint"
  output     = ["type=cacheonly"]
  cache-from = CI_CACHE != "" ? ["type=gha,scope=lint"] : []
  cache-to   = CI_CACHE != "" ? ["type=gha,scope=lint,mode=max"] : []
}

target "test" {
  inherits   = ["_common"]
  target     = "test"
  output     = ["type=cacheonly"]
  cache-from = CI_CACHE != "" ? ["type=gha,scope=test"] : []
  cache-to   = CI_CACHE != "" ? ["type=gha,scope=test,mode=max"] : []
}

target "runtime" {
  inherits   = ["_common"]
  target     = "runtime"
  tags       = ["prowler:local"]
  output     = CI_CACHE != "" ? ["type=cacheonly"] : ["type=docker"]
  cache-from = CI_CACHE != "" ? ["type=gha,scope=runtime"] : []
  cache-to   = CI_CACHE != "" ? ["type=gha,scope=runtime,mode=max"] : []
}

target "dist" {
  inherits = ["_common"]
  target   = "export"
  output   = ["type=local,dest=./dist"]
}
