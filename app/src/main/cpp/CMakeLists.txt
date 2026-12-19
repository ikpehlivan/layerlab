cmake_minimum_required(VERSION 3.22.1)
project(guard CXX)

add_library(guard SHARED guard.cpp)
target_compile_options(guard PRIVATE -O2 -fvisibility=hidden -fno-exceptions -fno-rtti)
