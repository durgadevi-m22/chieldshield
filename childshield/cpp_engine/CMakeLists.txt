cmake_minimum_required(VERSION 3.16)
project(childshield_engine LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(childshield_engine
    src/childshield_engine.cpp
    src/main.cpp
)

target_include_directories(childshield_engine PRIVATE include)

if(MSVC)
    target_compile_options(childshield_engine PRIVATE /W4 /O2)
else()
    target_compile_options(childshield_engine PRIVATE -Wall -Wextra -Wpedantic -O2)
endif()
