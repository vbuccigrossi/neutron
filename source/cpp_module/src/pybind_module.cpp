#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include "NeutronBridge.h"
#include "NeutronDataTypes.h"
#include "NeutronDataflow.h"
#include <clang/Frontend/FrontendActions.h>
#include <clang/Tooling/Tooling.h>
#include <clang/AST/ASTConsumer.h>
#include <clang/AST/RecursiveASTVisitor.h>
#include <memory>
#include <iostream>

namespace py = pybind11;
using namespace Neutron;

namespace {

class NeutronASTConsumer : public clang::ASTConsumer {
    std::vector<NeutronDataflowResult>& Results;
public:
    NeutronASTConsumer(std::vector<NeutronDataflowResult>& results) : Results(results) {}

    void HandleTranslationUnit(clang::ASTContext& Context) override {
        for (const clang::Decl* D : Context.getTranslationUnitDecl()->decls()) {
            if (const clang::FunctionDecl* FD = clang::dyn_cast<clang::FunctionDecl>(D)) {
                if (FD->hasBody()) {
                    std::unique_ptr<clang::CFG> CFG = clang::CFG::buildCFG(
                        FD, FD->getBody(), &Context, clang::CFG::BuildOptions());
                    if (CFG) {
                        NeutronDataflow analyzer(Context);
                        Results.push_back(analyzer.analyzeFunctionWithPaths(*CFG, Context, FD));
                    }
                }
            }
        }
    }
};

class NeutronAction : public clang::ASTFrontendAction {
public:
    NeutronAction(std::vector<NeutronDataflowResult>& results) : Results(results) {}

    std::unique_ptr<clang::ASTConsumer> CreateASTConsumer(
        clang::CompilerInstance& CI, clang::StringRef) override {
        return std::make_unique<NeutronASTConsumer>(Results);
    }

    std::vector<NeutronDataflowResult>& Results;
};

std::vector<NeutronDataflowResult> analyzeFile(
    const std::string& filePath, const std::vector<std::string>& extraArgs) {
    std::vector<NeutronDataflowResult> results;
    std::vector<std::string> commandLine = {"clang", filePath, "-fsyntax-only", "-std=c11"};
    commandLine.insert(commandLine.end(), extraArgs.begin(), extraArgs.end());

    // Create a FixedCompilationDatabase with the command line
    std::unique_ptr<clang::tooling::FixedCompilationDatabase> CompDB =
        std::make_unique<clang::tooling::FixedCompilationDatabase>(".", commandLine);

    NeutronAction action(results);
    clang::tooling::ClangTool tool(*CompDB, {filePath});
    int status = tool.run(clang::tooling::newFrontendActionFactory<NeutronAction>(&action).get());
    if (status != 0) {
        std::cerr << "ClangTool failed with status " << status << "\n";
    }
    return results;
}

} // anonymous namespace

PYBIND11_MODULE(neutron, m) {
    m.doc() = "Neutron static analysis module for C/C++ code, providing dataflow analysis with taint tracking and symbolic reasoning using Clang and Z3.";

    py::enum_<TaintKind>(m, "TaintKind", "Enumeration of possible taint sources in the code")
        .value("USER", TaintKind::USER, "Data originating from user input")
        .value("FILEIO", TaintKind::FILEIO, "Data read from file I/O operations")
        .value("SOCKET", TaintKind::SOCKET, "Data received from network sockets")
        .value("OTHER", TaintKind::OTHER, "Other unspecified taint sources");

    py::class_<FreedPointerInfo>(m, "FreedPointerInfo", "Details about a pointer that has been freed")
        .def(py::init<>())
        .def_readwrite("freedLine", &FreedPointerInfo::freedLine, "Line number where the pointer was freed")
        .def_readwrite("reason", &FreedPointerInfo::reason, "Reason or context for freeing the pointer");

    py::class_<Finding>(m, "Finding", "Represents a detected vulnerability or issue in the code")
        .def(py::init<>())
        .def_readwrite("file", &Finding::file, "Path to the file where the issue was found")
        .def_readwrite("function", &Finding::function, "Name of the function containing the issue")
        .def_readwrite("line", &Finding::line, "Line number where the issue occurs")
        .def_readwrite("severity", &Finding::severity, "Severity level (e.g., CRITICAL, HIGH, MEDIUM, LOW)")
        .def_readwrite("message", &Finding::message, "Description of the vulnerability")
        .def("toString", &Finding::toString, "Returns a string representation of the finding");

    py::class_<PathInfo>(m, "PathInfo", "Information about an execution path in the control flow graph")
        .def(py::init<>())
        .def_readwrite("conditions", &PathInfo::conditions, "Set of conditions (as strings) that must hold along the path")
        .def_readwrite("taintVars", &PathInfo::taintVars, "Map of variable names to their taint kinds")
        .def_readwrite("freedPtrs", &PathInfo::freedPtrs, "Map of pointer names to their free information")
        .def_readwrite("lastBlockID", &PathInfo::lastBlockID, "ID of the last control flow graph block in the path")
        .def_readwrite("endedInReturn", &PathInfo::endedInReturn, "True if the path ends with a return statement");

    py::class_<NeutronDataflowResult>(m, "NeutronDataflowResult", "Analysis results for a single function")
        .def(py::init<>())
        .def_readwrite("functionName", &NeutronDataflowResult::functionName, "Name of the analyzed function")
        .def_readwrite("fileName", &NeutronDataflowResult::fileName, "Path to the file containing the function")
        .def_readwrite("findings", &NeutronDataflowResult::findings, "List of detected vulnerabilities")
        .def_readwrite("paths", &NeutronDataflowResult::paths, "List of execution paths analyzed");

    m.def("analyzeFile",
          static_cast<std::vector<NeutronDataflowResult> (*)(const std::string&, const std::vector<std::string>&)>(&analyzeFile),
          py::arg("filePath"),
          py::arg("extraArgs") = std::vector<std::string>{},
          "Analyze a single C/C++ file and return dataflow analysis results.\n\n"
          "Args:\n"
          "    filePath (str): Path to the C/C++ source file to analyze.\n"
          "    extraArgs (list[str], optional): Additional compilation arguments (e.g., include paths).\n\n"
          "Returns:\n"
          "    list[NeutronDataflowResult]: List of analysis results for each function in the file.");
}
