from setuptools import Extension, setup


setup(
    ext_modules=[
        Extension(
            "_iris_trace_decoder",
            ["scripts/code_coverage/_iris_trace_decoder.c"],
            extra_compile_args=["-O3"],
        )
    ]
)
