cmake_minimum_required(VERSION 3.20)
project(SecureVotingC C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Enable compile commands for IDEs
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Find OpenSSL
find_package(OpenSSL REQUIRED COMPONENTS Crypto)

add_executable(securevoting
    src/main.c
    src/crypto.c
    src/registry.c
    src/ballots.c
    src/tally.c
)

target_include_directories(securevoting PRIVATE src)

target_link_libraries(securevoting PRIVATE OpenSSL::Crypto)

if(MSVC)
  target_compile_options(securevoting PRIVATE /W4 /WX-)
else()
  target_compile_options(securevoting PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()
